package delegationcaller

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationfirstprofile"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
)

func notActivated(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrCallerKeyNotActivated, fmt.Sprintf(format, args...))
}

// VerifyRuleActivation checks the section 6.4 predicates for one installed
// rule before its caller key may be loaded. Any failure means send is
// unavailable with caller_key_not_activated.
func VerifyRuleActivation(dataDir, nodeID string, nodeKey ed25519.PrivateKey, policyPub ed25519.PublicKey, policy *delegationpolicy.Policy, rule *delegationpolicy.Rule) (*ActivationRecord, *delegationfirstprofile.Approval, error) {
	_, rec, approval, _, err := verifyRuleActivationLoad(dataDir, nodeID, nodeKey, policyPub, policy, rule, true)
	return rec, approval, err
}

// LoadRuleCallerKey verifies the activation predicates and then loads the
// active caller key. The staged .next key is never consulted.
func LoadRuleCallerKey(dataDir, nodeID string, nodeKey ed25519.PrivateKey, policyPub ed25519.PublicKey, policy *delegationpolicy.Policy, rule *delegationpolicy.Rule) (ed25519.PrivateKey, error) {
	priv, _, _, _, err := verifyRuleActivationLoad(dataDir, nodeID, nodeKey, policyPub, policy, rule, true)
	return priv, err
}

func verifyRuleActivationLoad(dataDir, nodeID string, nodeKey ed25519.PrivateKey, policyPub ed25519.PublicKey, policy *delegationpolicy.Policy, rule *delegationpolicy.Rule, requireActiveKey bool) (ed25519.PrivateKey, *ActivationRecord, *delegationfirstprofile.Approval, *delegationadminaudit.Event, error) {
	if rule == nil {
		return nil, nil, nil, nil, notActivated("no policy rule")
	}
	if policy == nil {
		p, err := LoadInstalledPolicy(dataDir, nodeID, nodeKey, policyPub)
		if err != nil {
			return nil, nil, nil, nil, notActivated("installed policy unavailable: %v", err)
		}
		policy = p
	}
	// Use the installed rule of the same id, so verification covers the
	// currently installed scope.
	var installed *delegationpolicy.Rule
	for i := range policy.Rules {
		if policy.Rules[i].RuleID == rule.RuleID {
			installed = &policy.Rules[i]
			break
		}
	}
	if installed == nil {
		return nil, nil, nil, nil, notActivated("rule %q is not in the installed policy", rule.RuleID)
	}
	callerPub, err := identity.ParseSignKey(installed.CallerKey)
	if err != nil {
		return nil, nil, nil, nil, notActivated("rule caller_key is invalid")
	}
	fp := identity.Fingerprint(callerPub)
	recordPath := ActivationRecordPath(dataDir, fp)
	raw, err := os.ReadFile(recordPath)
	if err != nil {
		return nil, nil, nil, nil, notActivated("activation record for %s (%s) is missing: %v", installed.SubjectAgent, fp, err)
	}
	record, approval, _, err := VerifyActivationRecord(raw, nodeKey, policyPub)
	if err != nil {
		return nil, nil, nil, nil, notActivated("activation record for %s: %v", installed.SubjectAgent, err)
	}
	if record.KeyID != identity.Fingerprint(nodeKey.Public().(ed25519.PublicKey)) {
		return nil, nil, nil, nil, notActivated("activation record key does not match this node")
	}
	if record.Agent != installed.SubjectAgent || record.RuleID != installed.RuleID ||
		record.CallerFingerprint != fp || approval.CallerKey != installed.CallerKey ||
		approval.Agent != installed.SubjectAgent || approval.RuleID != installed.RuleID {
		return nil, nil, nil, nil, notActivated("activation record does not match rule %q and its caller_key", installed.RuleID)
	}
	scope, err := delegationfirstprofile.ScopeDigest(policy, *installed)
	if err != nil {
		return nil, nil, nil, nil, notActivated("scope digest: %v", err)
	}
	if record.ScopeDigest != scope || approval.ScopeDigest != scope {
		return nil, nil, nil, nil, notActivated("installed rule scope digest %s does not match activation record %s", scope, record.ScopeDigest)
	}
	detail, err := record.detailDigest()
	if err != nil {
		return nil, nil, nil, nil, notActivated("activation body digest: %v", err)
	}
	dir, cp := auditPathParts(dataDir)
	records, err := delegationadminaudit.Inspect(dir, cp, nodeKey)
	if err != nil {
		return nil, nil, nil, nil, notActivated("admin audit unavailable: %v", err)
	}
	var event *delegationadminaudit.Event
	var eventDigest string
	for i := range records {
		if records[i].Event.EventID != record.EventID {
			continue
		}
		d, derr := records[i].Event.Digest()
		if derr != nil {
			return nil, nil, nil, nil, notActivated("admin audit event digest: %v", derr)
		}
		ev := records[i].Event
		event = &ev
		eventDigest = d
		break
	}
	if event == nil {
		return nil, nil, nil, nil, notActivated("caller_registration event %s is missing from the admin audit", record.EventID)
	}
	if event.Kind != "caller_registration" || eventDigest != record.EventDigest ||
		event.DetailDigest != detail ||
		event.ReceiverNode != nodeID || event.SubjectAgent != installed.SubjectAgent ||
		event.SubjectNode != nodeID {
		return nil, nil, nil, nil, notActivated("caller_registration audit event does not match the activation record")
	}
	if !requireActiveKey {
		return nil, record, approval, event, nil
	}
	// Only the active caller key path is ever loaded; .next is never consulted.
	activePath := CallerKeyPath(dataDir, installed.SubjectAgent)
	priv, err := loadProtectedKey(activePath)
	if err != nil {
		return nil, nil, nil, nil, notActivated("active caller key for %s: %v", installed.SubjectAgent, err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	if identity.SignKeyString(pub) != installed.CallerKey || identity.Fingerprint(pub) != fp {
		return nil, nil, nil, nil, notActivated("active caller key does not match rule caller_key")
	}
	return priv, record, approval, event, nil
}

// VerifyInstalledActivations verifies all activation records whose rule and
// caller key are still named by the installed policy. Missing records are not
// an error here (send is merely unavailable until activation); corrupt or
// mismatched records refuse startup/recovery.
func VerifyInstalledActivations(dataDir, nodeID string, nodeKey ed25519.PrivateKey, policyPub ed25519.PublicKey, policy *delegationpolicy.Policy) error {
	if policy == nil {
		return fmt.Errorf("%w: installed policy is required", ErrInvalid)
	}
	allPending, perr := delegationwriteahead.ReadAll(dataDir, nodeKey)
	if perr != nil {
		return fmt.Errorf("%w: pending records: %v", ErrInvalid, perr)
	}
	pendingActivation := make(map[string]bool)
	for i := range allPending {
		loc := allPending[i].Record.Locator
		if loc.Type == delegationwriteahead.LocatorActivation {
			pendingActivation[loc.Fingerprint] = true
		}
	}
	entries, err := os.ReadDir(ActivationDir(dataDir))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".json") {
			return fmt.Errorf("%w: unexpected activation entry %q", ErrInvalid, name)
		}
		path := filepath.Join(ActivationDir(dataDir), name)
		fi, lerr := os.Lstat(path)
		if lerr != nil || !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: activation entry %q is not a regular file", ErrInvalid, name)
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		rec, approval, _, verr := VerifyActivationRecord(raw, nodeKey, policyPub)
		if verr != nil {
			return notActivated("activation record %s: %v", name, verr)
		}
		callerPub, perr := identity.ParseSignKey(approval.CallerKey)
		if perr != nil {
			return notActivated("activation record %s caller key: %v", name, perr)
		}
		fp := identity.Fingerprint(callerPub)
		if fp != rec.CallerFingerprint || name != fp+".json" {
			return notActivated("activation record %s fingerprint mismatch", name)
		}
		var rule *delegationpolicy.Rule
		for i := range policy.Rules {
			r := &policy.Rules[i]
			if r.RuleID == rec.RuleID {
				if p, err := identity.ParseSignKey(r.CallerKey); err == nil && identity.Fingerprint(p) == fp {
					rule = r
				}
				break
			}
		}
		if rule == nil {
			continue // record for a caller no longer named by the installed policy
		}
		if rec.Agent != rule.SubjectAgent || rec.RuleID != rule.RuleID {
			return notActivated("activation record %s does not match rule %q", name, rule.RuleID)
		}
		scope, serr := delegationfirstprofile.ScopeDigest(policy, *rule)
		if serr != nil {
			return serr
		}
		if rec.ScopeDigest != scope {
			return notActivated("activation record %s scope digest does not match installed rule", name)
		}
		// Pre-activation absence: activation writes its record (step 2)
		// before appending events and moving .next to the active path (steps
		// 3-4), and keeps the pending activation record durable until step 5.
		// An existing record with a matching pending activation, or a rule
		// with no record yet, is therefore intentionally pre-activation: the
		// active private key may legitimately be absent or still be the old
		// rotated key. Skip the active-key check only for that state. Every
		// other existing record is an established activation and must have a
		// matching active private key; missing or substituted key material is
		// damage and refuses policy installation and recovery.
		requireActiveKey := !pendingActivation[fp]
		if _, _, _, _, verr := verifyRuleActivationLoad(dataDir, nodeID, nodeKey, policyPub, policy, rule, requireActiveKey); verr != nil {
			return verr
		}
	}
	return nil
}
