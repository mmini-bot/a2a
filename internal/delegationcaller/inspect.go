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

// RequestInspection is the read-only view of one caller request file in
// staging/delegation or protected/caller-requests. Verification uses the
// supplied node, roster and policy facts and never creates, moves or removes
// any file.
type RequestInspection struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Digest      string `json:"digest"`
	ChallengeID string `json:"challenge_id"`
	Agent       string `json:"agent"`
	RuleID      string `json:"rule_id"`
	SubjectNode string `json:"subject_node"`
	CallerKey   string `json:"caller_key"`
	ExpiresAt   string `json:"expires_at"`
}

// InspectStagedRequests verifies and lists staging/delegation read-only.
func InspectStagedRequests(dataDir string, opts VerifyRequestOptions) ([]RequestInspection, error) {
	items, err := ListStagedRequests(dataDir, opts)
	if err != nil {
		return nil, err
	}
	return requestInspections(items), nil
}

// InspectPublishedRequests verifies and lists protected/caller-requests
// read-only.
func InspectPublishedRequests(dataDir string, opts VerifyRequestOptions) ([]RequestInspection, error) {
	items, err := ListPublishedRequests(dataDir, opts)
	if err != nil {
		return nil, err
	}
	return requestInspections(items), nil
}

// InspectRequests lists both staged and published caller requests read-only.
func InspectRequests(dataDir string, opts VerifyRequestOptions) (staged, published []RequestInspection, err error) {
	staged, err = InspectStagedRequests(dataDir, opts)
	if err != nil {
		return nil, nil, err
	}
	published, err = InspectPublishedRequests(dataDir, opts)
	if err != nil {
		return staged, nil, err
	}
	return staged, published, nil
}

func requestInspections(items []StagedRequest) []RequestInspection {
	out := make([]RequestInspection, 0, len(items))
	for _, item := range items {
		ri := RequestInspection{Name: item.Name, Path: item.Path, Digest: item.Digest}
		if item.Request != nil {
			ri.ChallengeID = item.Request.ChallengeID
			ri.Agent = item.Request.Agent
			ri.RuleID = item.Request.RuleID
			ri.SubjectNode = item.Request.SubjectNode
			ri.CallerKey = item.Request.CallerKey
			ri.ExpiresAt = item.Request.ExpiresAt
		}
		out = append(out, ri)
	}
	return out
}

// ActivationInspection is the read-only view of one node-signed activation
// record under protected/caller-activations.
type ActivationInspection struct {
	Name              string            `json:"name"`
	Path              string            `json:"path"`
	Digest            string            `json:"digest"`
	Agent             string            `json:"agent"`
	CallerFingerprint string            `json:"caller_fingerprint"`
	RuleID            string            `json:"rule_id"`
	ScopeDigest       string            `json:"scope_digest"`
	ApprovalDigest    string            `json:"approval_digest"`
	RequestDigest     string            `json:"request_digest"`
	PolicySeq         int64             `json:"policy_seq"`
	EventID           string            `json:"event_id"`
	EventDigest       string            `json:"event_digest"`
	Record            *ActivationRecord `json:"record,omitempty"`
}

// InspectActivations verifies every activation record read-only. It takes no
// store or ledger lock and never writes, repairs or removes a record.
func InspectActivations(dataDir string, nodeKey ed25519.PrivateKey, policyPub ed25519.PublicKey) ([]ActivationInspection, error) {
	dir := ActivationDir(dataDir)
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return []ActivationInspection{}, nil
	}
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	out := make([]ActivationInspection, 0, len(entries))
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".json") {
			return nil, fmt.Errorf("%w: unexpected activation entry %q", ErrInvalid, name)
		}
		path := filepath.Join(dir, name)
		fi, lerr := os.Lstat(path)
		if lerr != nil || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: activation entry %q is not a regular file", ErrInvalid, name)
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil, rerr
		}
		if len(raw) > 1<<20 {
			return nil, fmt.Errorf("%w: activation entry %q is too large", ErrInvalid, name)
		}
		rec, _, _, verr := VerifyActivationRecord(raw, nodeKey, policyPub)
		if verr != nil {
			return nil, fmt.Errorf("%s: %w", name, verr)
		}
		out = append(out, ActivationInspection{
			Name: name, Path: path, Digest: digestBytes(raw),
			Agent: rec.Agent, CallerFingerprint: rec.CallerFingerprint, RuleID: rec.RuleID,
			ScopeDigest: rec.ScopeDigest, ApprovalDigest: rec.ApprovalDigest,
			RequestDigest: rec.RequestDigest, PolicySeq: rec.PolicySeq,
			EventID: rec.EventID, EventDigest: rec.EventDigest, Record: rec,
		})
	}
	return out, nil
}

// InspectInstalledActivations performs the read-only P5-equivalent activation
// validation: every activation record whose rule and caller key are named by
// the installed policy must match the installed rule scope digest, its
// registration audit event (event id, event digest and body detail digest) and,
// unless a durable pending activation owns that caller fingerprint, its active
// caller key. adminRecords is the already verified administrative audit journal
// (allowing a journal ahead of its checkpoint for offline inspection); it never
// writes, repairs, moves or removes anything.
func InspectInstalledActivations(dataDir, nodeID string, nodeKey ed25519.PrivateKey, policyPub ed25519.PublicKey, policy *delegationpolicy.Policy, adminRecords []delegationadminaudit.Record) error {
	if policy == nil {
		return fmt.Errorf("%w: installed policy is required", ErrInvalid)
	}
	if len(policyPub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: policy key is required", ErrInvalid)
	}
	allPending, perr := delegationwriteahead.ReadAll(dataDir, nodeKey)
	if perr != nil {
		return fmt.Errorf("%w: pending records: %v", ErrInvalid, perr)
	}
	pendingActivation := make(map[string]bool)
	pendingCaller := make(map[string]*delegationwriteahead.PendingEvent)
	for i := range allPending {
		loc := allPending[i].Record.Locator
		if loc.Type != delegationwriteahead.LocatorActivation {
			continue
		}
		pendingActivation[loc.Fingerprint] = true
		for j := range allPending[i].Events {
			ev := &allPending[i].Events[j]
			if ev.Event != nil && ev.Event.Kind == "caller_registration" {
				pendingCaller[loc.Fingerprint] = ev
			}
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
		if len(raw) > 1<<20 {
			return fmt.Errorf("%w: activation entry %q is too large", ErrInvalid, name)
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
		if rec.Agent != rule.SubjectAgent || rec.RuleID != rule.RuleID ||
			approval.CallerKey != rule.CallerKey || approval.Agent != rule.SubjectAgent || approval.RuleID != rule.RuleID {
			return notActivated("activation record %s does not match rule %q and its caller_key", name, rule.RuleID)
		}
		scope, serr := delegationfirstprofile.ScopeDigest(policy, *rule)
		if serr != nil {
			return serr
		}
		if rec.ScopeDigest != scope || approval.ScopeDigest != scope {
			return notActivated("installed rule scope digest %s does not match activation record %s", scope, rec.ScopeDigest)
		}
		detail, derr := rec.detailDigest()
		if derr != nil {
			return notActivated("activation body digest: %v", derr)
		}
		var event *delegationadminaudit.Event
		var eventDigest string
		for i := range adminRecords {
			if adminRecords[i].Event.EventID != rec.EventID {
				continue
			}
			d, ederr := adminRecords[i].Event.Digest()
			if ederr != nil {
				return notActivated("admin audit event digest: %v", ederr)
			}
			ev := adminRecords[i].Event
			event = &ev
			eventDigest = d
			break
		}
		if event == nil {
			if pendingActivation[fp] {
				pe := pendingCaller[fp]
				if pe != nil && pe.Event != nil && pe.Event.EventID == rec.EventID &&
					pe.Digest == rec.EventDigest && pe.Event.DetailDigest == detail &&
					pe.Event.Kind == "caller_registration" && pe.Event.ReceiverNode == nodeID &&
					pe.Event.SubjectAgent == rule.SubjectAgent && pe.Event.SubjectNode == nodeID {
					event = pe.Event
					eventDigest = pe.Digest
				} else {
					return notActivated("pending registration event for %s does not match the activation record", name)
				}
			} else {
				return notActivated("caller_registration event %s is missing from the admin audit", rec.EventID)
			}
		}
		if event.Kind != "caller_registration" || eventDigest != rec.EventDigest ||
			event.DetailDigest != detail || event.ReceiverNode != nodeID ||
			event.SubjectAgent != rule.SubjectAgent || event.SubjectNode != nodeID {
			return notActivated("caller_registration audit event does not match the activation record")
		}
		if pendingActivation[fp] {
			// A durable pending activation record owns the key movement and
			// audit append steps; the active key may legitimately be absent,
			// old or still staged until P4 or activation resume completes.
			continue
		}
		activePath := CallerKeyPath(dataDir, rule.SubjectAgent)
		priv, kerr := loadProtectedKey(activePath)
		if kerr != nil {
			return notActivated("active caller key for %s: %v", rule.SubjectAgent, kerr)
		}
		pub := priv.Public().(ed25519.PublicKey)
		if identity.SignKeyString(pub) != rule.CallerKey || identity.Fingerprint(pub) != fp {
			return notActivated("active caller key does not match rule caller_key")
		}
	}
	return nil
}
