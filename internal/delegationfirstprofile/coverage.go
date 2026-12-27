package delegationfirstprofile

import (
	"crypto/ed25519"

	"github.com/mmini-bot/a2a/internal/delegationpolicy"
)

// CheckCoverage implements the complete coverage rule of section 6.3: every
// enabled candidate rule is covered either by a fresh approval in approvals or
// by an unchanged predecessor rule whose approval is in the ledger. Every
// approval in approvals must be verified under policyKey and used by an enabled
// candidate rule.
func CheckCoverage(candidate *delegationpolicy.Policy, prev *delegationpolicy.Policy, approvals []*Approval, ledger []*Approval, policyKey ed25519.PublicKey) error {
	if candidate == nil {
		return invalidf("candidate policy is required")
	}
	if len(policyKey) != ed25519.PublicKeySize && (len(approvals) > 0 || len(ledger) > 0) {
		return invalidf("expected an Ed25519 policy public key")
	}
	candidateDigest, err := candidate.Digest()
	if err != nil {
		return invalidf("candidate digest: %v", err)
	}
	for i, a := range approvals {
		if a == nil {
			return invalidf("approval %d is nil", i)
		}
		if err := verifyApprovalObject(a, policyKey); err != nil {
			return invalidf("approval %d: %v", i, err)
		}
	}
	for i, a := range ledger {
		if a == nil {
			return invalidf("ledger approval %d is nil", i)
		}
		if err := verifyApprovalObject(a, policyKey); err != nil {
			return invalidf("ledger approval %d: %v", i, err)
		}
	}

	genesis := candidate.Seq == 1 && candidate.Prev == ""
	if genesis && len(approvals) == 0 {
		for i := range candidate.Rules {
			if candidate.Rules[i].Enabled {
				return invalidf("genesis candidate with enabled rule %q requires an approval", candidate.Rules[i].RuleID)
			}
		}
	}

	prevDigest := ""
	if prev != nil {
		prevDigest, err = prev.Digest()
		if err != nil {
			return invalidf("predecessor digest: %v", err)
		}
	}
	used := make([]bool, len(approvals))
	for i := range candidate.Rules {
		rule := &candidate.Rules[i]
		if !rule.Enabled {
			continue
		}
		scope, err := ScopeDigest(candidate, *rule)
		if err != nil {
			return err
		}
		covered := false
		for j, a := range approvals {
			if matchesRuleApproval(a, candidateDigest, rule, scope) {
				used[j] = true
				covered = true
			}
		}
		if !covered && prev != nil {
			for j := range prev.Rules {
				old := &prev.Rules[j]
				if old.RuleID != rule.RuleID {
					continue
				}
				oldScope, err := ScopeDigest(prev, *old)
				if err != nil {
					return err
				}
				if oldScope != scope {
					continue
				}
				for _, a := range ledger {
					if a.CandidateDigest == prevDigest && a.RuleID == old.RuleID &&
						a.CallerKey == old.CallerKey && a.ScopeDigest == oldScope {
						covered = true
						break
					}
				}
				if covered {
					break
				}
			}
		}
		if !covered {
			return invalidf("enabled rule %q is not covered by an approval", rule.RuleID)
		}
	}
	for i, a := range approvals {
		if !used[i] {
			return invalidf("approval for rule %q is unused: it matches no enabled candidate rule", a.RuleID)
		}
	}
	return nil
}

func matchesRuleApproval(a *Approval, candidateDigest string, rule *delegationpolicy.Rule, scope string) bool {
	return a.CandidateDigest == candidateDigest &&
		a.RuleID == rule.RuleID &&
		a.CallerKey == rule.CallerKey &&
		a.ScopeDigest == scope
}
