package delegationcaller

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationfirstprofile"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/secretfile"
)

// ActivationBody is B of section 6.4.
type ActivationBody struct {
	Agent             string `json:"agent"`
	CallerFingerprint string `json:"caller_fingerprint"`
	RuleID            string `json:"rule_id"`
	ScopeDigest       string `json:"scope_digest"`
	ApprovalDigest    string `json:"approval_digest"`
	RequestDigest     string `json:"request_digest"`
	PolicySeq         int64  `json:"policy_seq"`
}

// ActivationRecord is the node-signed activation record at
// protected/caller-activations/<fingerprint>.json.
type ActivationRecord struct {
	Agent             string `json:"agent"`
	CallerFingerprint string `json:"caller_fingerprint"`
	RuleID            string `json:"rule_id"`
	ScopeDigest       string `json:"scope_digest"`
	ApprovalDigest    string `json:"approval_digest"`
	RequestDigest     string `json:"request_digest"`
	PolicySeq         int64  `json:"policy_seq"`
	ApprovalBytes     string `json:"approval_bytes"`
	EventID           string `json:"event_id"`
	EventDigest       string `json:"event_digest"`
	KeyID             string `json:"key_id"`
	Sig               string `json:"sig,omitempty"`
}

var (
	faultAfterPendingWrite  func() error
	faultAfterRecordWrite   func() error
	faultAfterRetireOld     func() error
	faultAfterStageRename   func() error
	faultAfterEventAppend   func() error
	faultAfterRequestRemove func() error
)

func (r *ActivationRecord) body() ActivationBody {
	return ActivationBody{
		Agent: r.Agent, CallerFingerprint: r.CallerFingerprint, RuleID: r.RuleID,
		ScopeDigest: r.ScopeDigest, ApprovalDigest: r.ApprovalDigest,
		RequestDigest: r.RequestDigest, PolicySeq: r.PolicySeq,
	}
}

func bodyBytes(b ActivationBody) ([]byte, error) { return jcs.Marshal(&b) }

func bodyDetailDigest(b ActivationBody) (string, error) {
	raw, err := bodyBytes(b)
	if err != nil {
		return "", err
	}
	return digestBytes(raw), nil
}

func (r *ActivationRecord) detailDigest() (string, error) { return bodyDetailDigest(r.body()) }

func activationUnsignedBytes(r *ActivationRecord) ([]byte, error) {
	u := *r
	u.Sig = ""
	return jcs.Marshal(&u)
}

func signActivationRecord(r *ActivationRecord, nodePriv ed25519.PrivateKey) ([]byte, error) {
	if r == nil || len(nodePriv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: activation record and node key are required", ErrInvalid)
	}
	pub := nodePriv.Public().(ed25519.PublicKey)
	r.KeyID = identity.Fingerprint(pub)
	r.Sig = ""
	if err := validateActivationRecordFields(r); err != nil {
		return nil, err
	}
	msg, err := activationUnsignedBytes(r)
	if err != nil {
		return nil, err
	}
	r.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(nodePriv, msg))
	return jcs.Marshal(r)
}

func validateActivationRecordFields(r *ActivationRecord) error {
	if r == nil || !identity.ValidAgentName(r.Agent) || !kidRe.MatchString(r.CallerFingerprint) {
		return fmt.Errorf("%w: activation identity", ErrInvalid)
	}
	if !validRuleID(r.RuleID) || !digestRe.MatchString(r.ScopeDigest) ||
		!digestRe.MatchString(r.ApprovalDigest) || !digestRe.MatchString(r.RequestDigest) ||
		r.PolicySeq <= 0 || r.PolicySeq >= 1<<53 {
		return fmt.Errorf("%w: activation body", ErrInvalid)
	}
	if r.ApprovalBytes == "" || ids.ValidateUUIDv7(r.EventID) != nil || !digestRe.MatchString(r.EventDigest) {
		return fmt.Errorf("%w: activation evidence", ErrInvalid)
	}
	if !kidRe.MatchString(r.KeyID) {
		return fmt.Errorf("%w: activation key_id", ErrInvalid)
	}
	return nil
}

// VerifyActivationRecord strictly decodes a node-signed activation record and
// verifies its embedded approval under policyPub and that approval matches B.
func VerifyActivationRecord(raw []byte, nodeKey ed25519.PrivateKey, policyPub ed25519.PublicKey) (*ActivationRecord, *delegationfirstprofile.Approval, []byte, error) {
	if len(nodeKey) != ed25519.PrivateKeySize || len(policyPub) != ed25519.PublicKeySize {
		return nil, nil, nil, fmt.Errorf("%w: node key and policy key are required", ErrInvalid)
	}
	var r ActivationRecord
	if err := jcs.Unmarshal(raw, &r); err != nil {
		return nil, nil, nil, fmt.Errorf("%w: activation record: %v", ErrInvalid, err)
	}
	canonical, err := jcs.Marshal(&r)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, nil, nil, fmt.Errorf("%w: activation record is not canonical JCS", ErrInvalid)
	}
	if err := validateActivationRecordFields(&r); err != nil {
		return nil, nil, nil, err
	}
	nodePub := nodeKey.Public().(ed25519.PublicKey)
	if r.KeyID != identity.Fingerprint(nodePub) {
		return nil, nil, nil, fmt.Errorf("%w: activation record key_id does not match the node key", ErrInvalid)
	}
	sig, err := decodeSig(r.Sig)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: activation record signature: %v", ErrInvalid, err)
	}
	msg, err := activationUnsignedBytes(&r)
	if err != nil {
		return nil, nil, nil, err
	}
	if !ed25519.Verify(nodePub, msg, sig) {
		return nil, nil, nil, fmt.Errorf("%w: activation record node signature", ErrInvalid)
	}
	approvalRaw, err := base64.StdEncoding.Strict().DecodeString(r.ApprovalBytes)
	if err != nil || base64.StdEncoding.EncodeToString(approvalRaw) != r.ApprovalBytes {
		return nil, nil, nil, fmt.Errorf("%w: activation approval bytes encoding", ErrInvalid)
	}
	approval, err := delegationfirstprofile.VerifyApproval(approvalRaw, policyPub)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: activation approval: %v", ErrInvalid, err)
	}
	ad, err := delegationfirstprofile.ApprovalDigest(approval)
	if err != nil || ad != r.ApprovalDigest {
		return nil, nil, nil, fmt.Errorf("%w: activation approval_digest does not match the embedded approval", ErrInvalid)
	}
	callerPub, err := identity.ParseSignKey(approval.CallerKey)
	if err != nil || identity.Fingerprint(callerPub) != r.CallerFingerprint {
		return nil, nil, nil, fmt.Errorf("%w: activation caller_fingerprint does not match the approval caller_key", ErrInvalid)
	}
	if approval.Agent != r.Agent || approval.RuleID != r.RuleID || approval.ScopeDigest != r.ScopeDigest ||
		approval.RequestDigest != r.RequestDigest {
		return nil, nil, nil, fmt.Errorf("%w: activation body does not match the embedded approval", ErrInvalid)
	}
	return &r, approval, approvalRaw, nil
}

// LoadInstalledPolicy opens the installed policy store and returns its verified
// head.
func LoadInstalledPolicy(dataDir, nodeID string, nodeKey ed25519.PrivateKey, policyPub ed25519.PublicKey) (*delegationpolicy.Policy, error) {
	ps, err := delegationpolicy.OpenStore(
		filepath.Join(dataDir, "state", "delegation-policy"),
		filepath.Join(dataDir, "protected", "delegation-policy.head"),
		nodeKey, policyPub)
	if err != nil {
		return nil, fmt.Errorf("%w: policy store: %v", ErrInvalid, err)
	}
	ps.SetNodeID(nodeID)
	head, err := ps.VerifiedHead()
	_ = ps.Close()
	if err != nil || head == nil {
		if err == nil {
			err = fmt.Errorf("no installed policy")
		}
		return nil, fmt.Errorf("%w: policy head: %v", ErrInvalid, err)
	}
	return head, nil
}

func callerRegistrationEventID(challengeID string) string {
	sum := sha256.Sum256([]byte("delegation-caller-registration-v1\n" + challengeID))
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func keyRotationEventID(oldFP, newFP string) string {
	sum := sha256.Sum256([]byte("delegation-caller-key-rotation-v1\n" + oldFP + "\n" + newFP))
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// KeyRotationDetailDigest is the detail digest recorded by a key_rotation
// event for one caller key replacement.
func KeyRotationDetailDigest(agent, oldFP, newFP, ruleID string) (string, error) {
	doc := struct {
		Agent           string `json:"agent"`
		FromFingerprint string `json:"from_fingerprint"`
		RuleID          string `json:"rule_id"`
		ToFingerprint   string `json:"to_fingerprint"`
	}{agent, oldFP, ruleID, newFP}
	raw, err := jcs.Marshal(doc)
	if err != nil {
		return "", err
	}
	return digestBytes(raw), nil
}

// ActivationOptions configures caller activation on S.
type ActivationOptions struct {
	DataDir         string
	NodeID          string
	NodeKey         ed25519.PrivateKey
	PolicyPublicKey ed25519.PublicKey
	Roster          *roster.Roster
	ApprovalRaw     []byte
	Reason          string
	Repair          bool
	Now             time.Time
}

// ActivationResult reports a completed or resumed activation.
type ActivationResult struct {
	Record            *ActivationRecord
	Approval          *delegationfirstprofile.Approval
	RecordPath        string
	KeyPath           string
	RetiredOldPath    string
	CallerFingerprint string
	ApprovalDigest    string
	RequestDigest     string
	EventID           string
	EventDigest       string
	Resumed           bool
	Repaired          bool
}

func (o *ActivationOptions) now() time.Time {
	if o.Now.IsZero() {
		return time.Now().UTC()
	}
	return o.Now.UTC()
}

func pendingForFingerprint(dataDir string, nodeKey ed25519.PrivateKey, fp string) ([]delegationwriteahead.Pending, error) {
	all, err := delegationwriteahead.ReadAll(dataDir, nodeKey)
	if err != nil {
		return nil, err
	}
	out := make([]delegationwriteahead.Pending, 0)
	for i := range all {
		loc := all[i].Record.Locator
		if loc.Type == delegationwriteahead.LocatorActivation && loc.Fingerprint == fp {
			out = append(out, all[i])
		}
	}
	return out, nil
}

type activationPending struct {
	records   []delegationwriteahead.Pending
	caller    *delegationwriteahead.PendingEvent
	callerLoc delegationwriteahead.Locator
	rotation  *delegationwriteahead.PendingEvent
}

func pendingEvents(pending []delegationwriteahead.Pending) []delegationwriteahead.PendingEvent {
	out := make([]delegationwriteahead.PendingEvent, 0, len(pending))
	for i := range pending {
		p := &pending[i]
		if len(p.Events) > 0 {
			out = append(out, p.Events...)
			continue
		}
		if p.Event != nil {
			out = append(out, delegationwriteahead.PendingEvent{Event: p.Event, Raw: p.Raw, Digest: p.Digest})
		}
	}
	return out
}

func collectActivationPending(pending []delegationwriteahead.Pending) (*activationPending, error) {
	st := &activationPending{records: append([]delegationwriteahead.Pending(nil), pending...)}
	for i := range pending {
		p := &pending[i]
		events := pendingEvents([]delegationwriteahead.Pending{*p})
		for j := range events {
			ev := events[j]
			if ev.Event == nil {
				return nil, fmt.Errorf("%w: empty activation pending event", ErrInvalid)
			}
			switch ev.Event.Kind {
			case "caller_registration":
				if st.caller != nil {
					return nil, fmt.Errorf("%w: duplicate caller_registration pending event", ErrInvalid)
				}
				ec := ev
				st.caller = &ec
				st.callerLoc = p.Record.Locator
			case "key_rotation":
				if st.rotation != nil {
					return nil, fmt.Errorf("%w: duplicate key_rotation pending event", ErrInvalid)
				}
				ec := ev
				st.rotation = &ec
			case "caller_removal":
				return nil, fmt.Errorf("%w: caller_removal pending record is not part of caller activation", ErrInvalid)
			default:
				return nil, fmt.Errorf("%w: unsupported activation event kind %q", ErrInvalid, ev.Event.Kind)
			}
		}
	}
	return st, nil
}

func newActivationPending(dataDir string, nodeKey ed25519.PrivateKey, events []*delegationadminaudit.Event, loc delegationwriteahead.Locator) (*delegationwriteahead.Pending, error) {
	if len(events) == 0 || events[0] == nil {
		return nil, fmt.Errorf("%w: activation pending record requires events", ErrInvalid)
	}
	raws := make([][]byte, len(events))
	for i, ev := range events {
		if ev == nil {
			return nil, fmt.Errorf("%w: activation pending record has a nil event", ErrInvalid)
		}
		raw, err := ev.Canonical()
		if err != nil {
			return nil, err
		}
		raws[i] = raw
	}
	_, raw, err := delegationwriteahead.NewRecordWithEvents(raws, loc, nodeKey)
	if err != nil {
		return nil, err
	}
	if err := delegationwriteahead.Write(dataDir, events[0].EventID, raw); err != nil {
		return nil, err
	}
	decoded, err := delegationwriteahead.Decode(raw, events[0].EventID+".json", nodeKey)
	if err != nil {
		return nil, err
	}
	decoded.Path = delegationwriteahead.Path(dataDir, events[0].EventID)
	return &decoded, nil
}

// verifyAdminAuditAvailable opens the admin audit store and requires a
// successful Head() before any activation mutation or pending write.
func verifyAdminAuditAvailable(dataDir string, nodeKey ed25519.PrivateKey) error {
	dir, cp := auditPathParts(dataDir)
	s, err := delegationadminaudit.Open(dir, cp, nodeKey)
	if err != nil {
		return fmt.Errorf("%w: admin audit unavailable: %v", ErrInvalid, err)
	}
	_, _, headErr := s.Head()
	closeErr := s.Close()
	if headErr != nil {
		return fmt.Errorf("%w: admin audit head: %v", ErrInvalid, headErr)
	}
	if closeErr != nil {
		return fmt.Errorf("%w: admin audit close: %v", ErrInvalid, closeErr)
	}
	return nil
}

// ensureRotationCoverage refuses to rotate an existing active caller key
// without the key_rotation event recorded in the durable pending record.
func ensureRotationCoverage(dataDir, agent, fp string, hasRotation bool) error {
	if hasRotation {
		return nil
	}
	activePriv, activeExists, err := loadKeyIfExists(CallerKeyPath(dataDir, agent))
	if err != nil {
		return err
	}
	if activeExists && identity.Fingerprint(activePriv.Public().(ed25519.PublicKey)) != fp {
		return fmt.Errorf("%w: pending activation record for %s lacks the key_rotation event for active caller key %s",
			ErrAdminOperationIncomplete, fp, identity.Fingerprint(activePriv.Public().(ed25519.PublicKey)))
	}
	return nil
}

func findPublishedRequest(dataDir string, opts VerifyRequestOptions, digest, challengeID string) (*Request, []byte, string, bool, error) {
	items, err := listDirRequests(CallerRequestsDir(dataDir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, "", false, nil
		}
		return nil, nil, "", false, err
	}
	for i := range items {
		if items[i].Digest != digest {
			continue
		}
		req, verr := VerifyRequestForNode(items[i].Raw, opts)
		if verr != nil {
			return nil, nil, "", false, verr
		}
		if req.ChallengeID != challengeID {
			continue
		}
		return req, items[i].Raw, items[i].Path, true, nil
	}
	return nil, nil, "", false, nil
}

func loadKeyIfExists(path string) (ed25519.PrivateKey, bool, error) {
	if _, err := os.Lstat(path); err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	priv, err := loadProtectedKey(path)
	if err != nil {
		return nil, true, err
	}
	return priv, true, nil
}

// checkActivationKeyReplacement validates the active and staged caller keys for
// an activation (or its rerun/recovery). When the approved caller key is
// already at the active path, any staged .next key is neither read nor
// validated and stagedExists is reported false, so recovery can finish the
// remaining steps without touching an unrelated staged key (moveActivationKeys
// still reconciles a matching orphaned .next.pub). Otherwise the staged .next
// key must be present and match the approved caller key, and an invalid .next
// key refuses as well. This is the single staged key replacement check shared
// by CLI activation and P4 recovery.
func checkActivationKeyReplacement(dataDir, agent, fp, callerKey string, firstAttempt bool) (activeIsNew, stagedExists bool, err error) {
	activePath := CallerKeyPath(dataDir, agent)
	stagedPath := CallerNextKeyPath(dataDir, agent)
	activePriv, activeExists, err := loadKeyIfExists(activePath)
	if err != nil {
		return false, false, err
	}
	activeIsNew = activeExists && identity.Fingerprint(activePriv.Public().(ed25519.PublicKey)) == fp
	if activeExists && activeIsNew {
		if identity.SignKeyString(activePriv.Public().(ed25519.PublicKey)) != callerKey {
			return false, false, fmt.Errorf("%w: active key does not match the approval caller_key", ErrInvalid)
		}
		return true, false, nil
	}
	stagedPriv, stagedExists, err := loadKeyIfExists(stagedPath)
	if err != nil {
		return false, false, err
	}
	if stagedExists {
		if identity.Fingerprint(stagedPriv.Public().(ed25519.PublicKey)) != fp ||
			identity.SignKeyString(stagedPriv.Public().(ed25519.PublicKey)) != callerKey {
			return false, true, fmt.Errorf("%w: staged key does not match the approval caller_key", ErrInvalid)
		}
	}
	if firstAttempt && !stagedExists {
		return activeIsNew, false, fmt.Errorf("%w: staged caller key for agent %q is missing", ErrInvalid, agent)
	}
	if !activeIsNew && !stagedExists {
		return false, false, fmt.Errorf("%w: staged caller key for agent %q is missing", ErrInvalid, agent)
	}
	return activeIsNew, stagedExists, nil
}

func moveActivationKeys(dataDir, agent, fp string) (retiredOld string, err error) {
	activePath := CallerKeyPath(dataDir, agent)
	stagedPath := CallerNextKeyPath(dataDir, agent)
	activePriv, activeExists, err := loadKeyIfExists(activePath)
	if err != nil {
		return "", err
	}
	if activeExists && identity.Fingerprint(activePriv.Public().(ed25519.PublicKey)) == fp {
		// The approved caller key is already active. Reconcile a matching
		// orphaned staged public key left by a crash between the private-key
		// rename and public-key cleanup. Leave an unrelated or malformed
		// staged .next key pair untouched; it may belong to another request.
		if err := reconcileStagedPublicKey(dataDir, agent, activePriv.Public().(ed25519.PublicKey)); err != nil {
			return "", err
		}
		return retiredOld, nil
	}
	stagedPriv, stagedExists, err := loadKeyIfExists(stagedPath)
	if err != nil {
		return "", err
	}
	if stagedExists && identity.Fingerprint(stagedPriv.Public().(ed25519.PublicKey)) != fp {
		return "", fmt.Errorf("%w: staged key does not match caller fingerprint %s", ErrStagedConflict, fp)
	}
	// Never retire the old active key without a verified replacement. This is
	// defensive: CLI activation and P4 recovery already check the replacement
	// before appending events or calling this function.
	if !stagedExists {
		return "", fmt.Errorf("%w: staged caller key for agent %q is missing", ErrStagedConflict, agent)
	}
	if activeExists {
		oldFP := identity.Fingerprint(activePriv.Public().(ed25519.PublicKey))
		if err := os.MkdirAll(retiredDir(dataDir), 0o700); err != nil {
			return "", err
		}
		dest := RetiredKeyPath(dataDir, oldFP)
		if _, lerr := os.Lstat(dest); lerr == nil {
			return "", fmt.Errorf("%w: retired key path %s already exists", ErrStagedConflict, dest)
		} else if !os.IsNotExist(lerr) {
			return "", lerr
		}
		if err := os.Rename(activePath, dest); err != nil {
			return "", err
		}
		if _, err := fsutil.SyncDir(keysDir(dataDir)); err != nil {
			return "", err
		}
		if _, err := fsutil.SyncDir(retiredDir(dataDir)); err != nil {
			return "", err
		}
		retiredOld = dest
		if faultAfterRetireOld != nil {
			if ferr := faultAfterRetireOld(); ferr != nil {
				return retiredOld, ferr
			}
		}
		activeExists = false
	}
	if stagedExists {
		if err := os.Rename(stagedPath, activePath); err != nil {
			return retiredOld, err
		}
		if _, err := fsutil.SyncDir(keysDir(dataDir)); err != nil {
			return retiredOld, err
		}
		if faultAfterStageRename != nil {
			if ferr := faultAfterStageRename(); ferr != nil {
				return retiredOld, ferr
			}
		}
		// Remove the matching staged public key if keygen produced one.
		if err := reconcileStagedPublicKey(dataDir, agent, stagedPriv.Public().(ed25519.PublicKey)); err != nil {
			return retiredOld, err
		}
		return retiredOld, nil
	}
	return retiredOld, nil
}

// reconcileStagedPublicKey removes keys/delegation-caller-<agent>.next.pub
// when it matches expected, completing key replacement after a crash between
// the private-key rename and this cleanup. A missing, malformed or unrelated
// staged public key is left untouched.
func reconcileStagedPublicKey(dataDir, agent string, expected ed25519.PublicKey) error {
	pubPath := CallerNextPubPath(dataDir, agent)
	raw, err := os.ReadFile(pubPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	p, perr := identity.ParseSignKey(strings.TrimSpace(string(raw)))
	if perr != nil || identity.SignKeyString(p) != identity.SignKeyString(expected) {
		return nil
	}
	if err := os.Remove(pubPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	_, err = fsutil.SyncDir(keysDir(dataDir))
	return err
}

func auditPathParts(dataDir string) (dir, cp string) {
	return filepath.Join(dataDir, "state", "delegation-admin-audit"),
		filepath.Join(dataDir, "protected", "delegation-admin-audit.head")
}

func findAuditEvent(dataDir string, nodeKey ed25519.PrivateKey, eventID string) (*delegationadminaudit.Event, string, bool, error) {
	dir, cp := auditPathParts(dataDir)
	records, err := delegationadminaudit.Inspect(dir, cp, nodeKey)
	if err != nil {
		return nil, "", false, err
	}
	for _, rec := range records {
		if rec.Event.EventID != eventID {
			continue
		}
		d, derr := rec.Event.Digest()
		if derr != nil {
			return nil, "", false, derr
		}
		ev := rec.Event
		return &ev, d, true, nil
	}
	return nil, "", false, nil
}

func appendActivationEvents(dataDir, nodeID string, nodeKey ed25519.PrivateKey, pending []delegationwriteahead.Pending) error {
	if len(pending) == 0 {
		return nil
	}
	events := pendingEvents(pending)
	if len(events) == 0 {
		return nil
	}
	dir, cp := auditPathParts(dataDir)
	s, err := delegationadminaudit.Open(dir, cp, nodeKey)
	if err != nil {
		return fmt.Errorf("%w: admin audit: %v", ErrInvalid, err)
	}
	actorKID := identity.Fingerprint(nodeKey.Public().(ed25519.PublicKey))
	// Append caller_registration before key_rotation deterministically.
	ordered := append([]delegationwriteahead.PendingEvent(nil), events...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].Event.Kind == ordered[j].Event.Kind {
			return ordered[i].Event.EventID < ordered[j].Event.EventID
		}
		return ordered[i].Event.Kind == "caller_registration"
	})
	appendErr := func() error {
		for i := range ordered {
			p := &ordered[i]
			existing, found, lerr := s.LookupDigest(p.Event.EventID)
			if lerr != nil {
				return lerr
			}
			if found {
				if existing == p.Digest {
					continue
				}
				// A conflicting event byte sequence: append integrity_failure and fail.
				detail := p.Event.DetailDigest
				if detail == "" {
					detail = p.Digest
				}
				ev, nerr := delegationadminaudit.NewIntegrityFailureEvent(nodeID, actorKID,
					"protected-delegation", "integrity_failure", detail, p.Event.EventTime,
					"activation_pending_event_conflict\n"+p.Event.EventID)
				if nerr == nil {
					if _, aerr := s.Append(*ev); aerr != nil && !isConflict(aerr) {
						_ = aerr
					}
				}
				return fmt.Errorf("%w: %w: activation pending event %s conflicts with recorded bytes",
					ErrInvalid, delegationadminaudit.ErrConflict, p.Event.EventID)
			}
			if _, aerr := s.Append(*p.Event); aerr != nil {
				return aerr
			}
			if faultAfterEventAppend != nil {
				if ferr := faultAfterEventAppend(); ferr != nil {
					return ferr
				}
			}
		}
		return nil
	}()
	closeErr := s.Close()
	if appendErr != nil {
		return appendErr
	}
	if closeErr != nil {
		return closeErr
	}
	return nil
}

func isConflict(err error) bool {
	return strings.Contains(err.Error(), "duplicate audit event ID")
}

func removePublishedRequest(dataDir, requestDigest string) error {
	items, err := listDirRequests(CallerRequestsDir(dataDir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for i := range items {
		if items[i].Digest != requestDigest {
			continue
		}
		if err := os.Remove(items[i].Path); err != nil && !os.IsNotExist(err) {
			return err
		}
		if _, err := fsutil.SyncDir(CallerRequestsDir(dataDir)); err != nil {
			return err
		}
		if faultAfterRequestRemove != nil {
			if ferr := faultAfterRequestRemove(); ferr != nil {
				return ferr
			}
		}
	}
	return nil
}

func writeActivationRecord(dataDir, fp string, record *ActivationRecord, nodeKey ed25519.PrivateKey) error {
	raw, err := signActivationRecord(record, nodeKey)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(ActivationDir(dataDir), 0o700); err != nil {
		return err
	}
	if _, err := secretfile.Write(ActivationRecordPath(dataDir, fp), raw, 0o600, secretfile.Key); err != nil {
		return err
	}
	if _, err := fsutil.SyncDir(ActivationDir(dataDir)); err != nil {
		return err
	}
	if faultAfterRecordWrite != nil {
		if ferr := faultAfterRecordWrite(); ferr != nil {
			return ferr
		}
	}
	return nil
}

// Activate performs or resumes caller activation on S (section 6.4).
func Activate(opts ActivationOptions) (*ActivationResult, error) {
	if opts.DataDir == "" || !identity.ValidNodeID(opts.NodeID) || len(opts.NodeKey) != ed25519.PrivateKeySize ||
		len(opts.PolicyPublicKey) != ed25519.PublicKeySize || len(opts.ApprovalRaw) == 0 {
		return nil, fmt.Errorf("%w: data dir, node identity, policy key and approval are required", ErrInvalid)
	}
	if !delegationadminaudit.ValidReason(opts.Reason) {
		return nil, fmt.Errorf("%w: --reason must match [a-z0-9_]{1,64}", ErrInvalid)
	}
	now := opts.now()
	policy, err := LoadInstalledPolicy(opts.DataDir, opts.NodeID, opts.NodeKey, opts.PolicyPublicKey)
	if err != nil {
		return nil, err
	}
	approval, err := delegationfirstprofile.VerifyApproval(opts.ApprovalRaw, opts.PolicyPublicKey)
	if err != nil {
		return nil, err
	}
	approvalRaw, err := jcs.Marshal(approval)
	if err != nil {
		return nil, err
	}
	approvalDigest, err := delegationfirstprofile.ApprovalDigest(approval)
	if err != nil {
		return nil, err
	}
	callerPub, err := identity.ParseSignKey(approval.CallerKey)
	if err != nil {
		return nil, fmt.Errorf("%w: approval caller_key", ErrInvalid)
	}
	fp := identity.Fingerprint(callerPub)
	var rule *delegationpolicy.Rule
	for i := range policy.Rules {
		if policy.Rules[i].RuleID == approval.RuleID {
			rule = &policy.Rules[i]
			break
		}
	}
	if rule == nil {
		return nil, fmt.Errorf("%w: installed policy has no rule %q", ErrInvalid, approval.RuleID)
	}
	if rule.CallerKey != approval.CallerKey || rule.SubjectAgent != approval.Agent {
		return nil, fmt.Errorf("%w: installed rule %q does not name the approved caller_key and subject_agent", ErrInvalid, approval.RuleID)
	}
	scope, err := delegationfirstprofile.ScopeDigest(policy, *rule)
	if err != nil {
		return nil, err
	}
	if scope != approval.ScopeDigest {
		return nil, fmt.Errorf("%w: installed rule scope digest %s does not match approval scope_digest %s", ErrInvalid, scope, approval.ScopeDigest)
	}

	if err := verifyAdminAuditAvailable(opts.DataDir, opts.NodeKey); err != nil {
		return nil, err
	}

	pending, err := pendingForFingerprint(opts.DataDir, opts.NodeKey, fp)
	if err != nil {
		return nil, err
	}
	pendingState, err := collectActivationPending(pending)
	if err != nil {
		return nil, err
	}
	callerPending := pendingState.caller
	rotationPending := pendingState.rotation

	recordPath := ActivationRecordPath(opts.DataDir, fp)
	var record *ActivationRecord
	recordExists := false
	repairedNow := false
	if raw, lerr := os.ReadFile(recordPath); lerr == nil {
		rec, recApproval, _, verr := VerifyActivationRecord(raw, opts.NodeKey, opts.PolicyPublicKey)
		if verr != nil {
			return nil, verr
		}
		if recApproval.ChallengeID != approval.ChallengeID || rec.ApprovalDigest != approvalDigest ||
			rec.RequestDigest != approval.RequestDigest || rec.CallerFingerprint != fp || rec.Agent != approval.Agent ||
			rec.RuleID != approval.RuleID || rec.ScopeDigest != approval.ScopeDigest {
			return nil, fmt.Errorf("%w: existing activation record does not match the supplied approval", ErrInvalid)
		}
		if rec.ScopeDigest != scope {
			return nil, fmt.Errorf("%w: existing activation record scope digest does not match the installed policy", ErrInvalid)
		}
		record = rec
		recordExists = true
	} else if !os.IsNotExist(lerr) {
		return nil, lerr
	}
	firstAttempt := !recordExists && len(pending) == 0 && !opts.Repair

	// Verify the published pending request when it still exists.
	verifyReqOpts := VerifyRequestOptions{NodeID: opts.NodeID, NodeKey: opts.NodeKey, Roster: opts.Roster, Policy: policy, Now: now}
	req, _, _, reqFound, rerr := findPublishedRequest(opts.DataDir, verifyReqOpts, approval.RequestDigest, approval.ChallengeID)
	if rerr != nil {
		return nil, rerr
	}
	if reqFound {
		if req.Agent != approval.Agent || req.CallerKey != approval.CallerKey || req.RuleID != approval.RuleID ||
			req.ChallengeID != approval.ChallengeID || req.SubjectNode != opts.NodeID {
			return nil, fmt.Errorf("%w: pending request does not match the approval", ErrInvalid)
		}
		if d, derr := req.Digest(); derr != nil || d != approval.RequestDigest {
			return nil, fmt.Errorf("%w: pending request digest does not match the approval", ErrInvalid)
		}
		exp, eerr := req.expiresAt()
		if firstAttempt && (eerr != nil || !now.Before(exp)) {
			return nil, fmt.Errorf("%w: challenge expired at %s", ErrExpired, req.ExpiresAt)
		}
	} else if firstAttempt {
		return nil, fmt.Errorf("%w: pending caller request for challenge %s was not found", ErrInvalid, approval.ChallengeID)
	}

	// Verify staged/active key state.
	activePath := CallerKeyPath(opts.DataDir, approval.Agent)
	activePriv, activeExists, err := loadKeyIfExists(activePath)
	if err != nil {
		if firstAttempt {
			return nil, err
		}
		return nil, fmt.Errorf("%w: active caller key for caller %s unavailable: %v",
			ErrAdminOperationIncomplete, fp, err)
	}
	activeIsNew, stagedExists, err := checkActivationKeyReplacement(opts.DataDir, approval.Agent, fp, approval.CallerKey, firstAttempt)
	if err != nil {
		if firstAttempt {
			return nil, err
		}
		return nil, fmt.Errorf("%w: staged caller key replacement for caller %s unavailable: %v",
			ErrAdminOperationIncomplete, fp, err)
	}
	// --repair rebuilds a lost record from its matching audit event, only
	// after the active/staged key state has been validated.
	if !recordExists && opts.Repair {
		rec, rerr := repairRecordFromAudit(&opts, policy, approval, approvalRaw, approvalDigest, fp)
		if rerr != nil {
			return nil, rerr
		}
		record = rec
		recordExists = true
		repairedNow = true
	}
	if recordExists && record.ScopeDigest != scope {
		return nil, fmt.Errorf("%w: activation record scope digest does not match the installed policy", ErrInvalid)
	}

	// Complete detection: record, active key, no pending, event present, request gone.
	complete := false
	if recordExists && activeIsNew && !stagedExists && len(pending) == 0 {
		ev, edig, found, aerr := findAuditEvent(opts.DataDir, opts.NodeKey, record.EventID)
		if aerr != nil {
			return nil, aerr
		}
		if !found {
			return nil, fmt.Errorf("%w: activation record event %s is missing from the admin audit", ErrInvalid, record.EventID)
		}
		if edig != record.EventDigest || ev.Kind != "caller_registration" {
			return nil, fmt.Errorf("%w: activation record event digest does not match the admin audit", ErrInvalid)
		}
		detail, derr := record.detailDigest()
		if derr != nil || ev.DetailDigest != detail {
			return nil, fmt.Errorf("%w: activation record body digest does not match the admin audit event", ErrInvalid)
		}
		if !reqFound {
			complete = true
		}
	}
	oldActiveFP := ""
	if activeExists && !activeIsNew {
		oldActiveFP = identity.Fingerprint(activePriv.Public().(ed25519.PublicKey))
	}
	if complete {
		if repairedNow {
			return activationResult(record, approval, opts, approvalDigest, "", false, true), nil
		}
		return nil, ErrAlreadyActivated
	}
	if len(pending) > 0 || recordExists {
		if err := ensureRotationCoverage(opts.DataDir, approval.Agent, fp, rotationPending != nil); err != nil {
			return nil, err
		}
	}

	// Body B and detail digest. On resume use the recorded or pending body.
	body := ActivationBody{
		Agent: approval.Agent, CallerFingerprint: fp, RuleID: approval.RuleID,
		ScopeDigest: approval.ScopeDigest, ApprovalDigest: approvalDigest,
		RequestDigest: approval.RequestDigest, PolicySeq: policy.Seq,
	}
	if recordExists {
		body = record.body()
	} else if pendingState.caller != nil && pendingState.callerLoc.PolicySeq > 0 {
		body.PolicySeq = int64(pendingState.callerLoc.PolicySeq)
	}
	detailDigest, err := bodyDetailDigest(body)
	if err != nil {
		return nil, err
	}
	if pendingState.caller != nil {
		if pendingState.caller.Event.DetailDigest != detailDigest {
			return nil, fmt.Errorf("%w: pending caller_registration event does not match the activation body", ErrInvalid)
		}
		if pendingState.callerLoc.ApprovalBytes != "" {
			locApproval, lerr := base64.StdEncoding.Strict().DecodeString(pendingState.callerLoc.ApprovalBytes)
			if lerr != nil {
				return nil, fmt.Errorf("%w: pending activation approval bytes", ErrInvalid)
			}
			a, verr := delegationfirstprofile.VerifyApproval(locApproval, opts.PolicyPublicKey)
			if verr != nil {
				return nil, verr
			}
			ad, derr := delegationfirstprofile.ApprovalDigest(a)
			if derr != nil || ad != approvalDigest {
				return nil, fmt.Errorf("%w: pending activation approval does not match the supplied approval", ErrInvalid)
			}
		}
	}
	if recordExists && callerPending != nil {
		if callerPending.Event.EventID != record.EventID || callerPending.Digest != record.EventDigest {
			return nil, fmt.Errorf("%w: pending caller_registration event does not match activation record", ErrInvalid)
		}
		if callerPending.Event.DetailDigest != detailDigest {
			return nil, fmt.Errorf("%w: pending caller_registration detail digest does not match activation record", ErrInvalid)
		}
	}
	if rotationPending != nil && recordExists && record.EventDigest == "" {
		return nil, fmt.Errorf("%w: incomplete activation evidence", ErrInvalid)
	}

	// Step 1: one durable pending record carrying every event this activation
	// will append, written before any mutation.
	if !recordExists && len(pending) == 0 {
		eventTime := ids.Format(now)
		regEv := &delegationadminaudit.Event{
			V: 1, Type: delegationadminaudit.EventType, EventID: callerRegistrationEventID(approval.ChallengeID),
			EventTime: eventTime, ReceiverNode: opts.NodeID,
			ActorKID: identity.Fingerprint(opts.NodeKey.Public().(ed25519.PublicKey)),
			Kind:     "caller_registration", Domain: policy.Domain, SubjectNode: opts.NodeID,
			SubjectAgent: approval.Agent, Reason: opts.Reason, DetailDigest: detailDigest,
		}
		if _, verr := regEv.Canonical(); verr != nil {
			return nil, fmt.Errorf("%w: caller_registration event: %v", ErrInvalid, verr)
		}
		events := []*delegationadminaudit.Event{regEv}
		if oldActiveFP != "" {
			rotDetail, rderr := KeyRotationDetailDigest(approval.Agent, oldActiveFP, fp, approval.RuleID)
			if rderr != nil {
				return nil, rderr
			}
			rotEv := &delegationadminaudit.Event{
				V: 1, Type: delegationadminaudit.EventType, EventID: keyRotationEventID(oldActiveFP, fp),
				EventTime: eventTime, ReceiverNode: opts.NodeID,
				ActorKID: identity.Fingerprint(opts.NodeKey.Public().(ed25519.PublicKey)),
				Kind:     "key_rotation", Domain: policy.Domain, SubjectNode: opts.NodeID,
				SubjectAgent: approval.Agent, Reason: opts.Reason, DetailDigest: rotDetail,
			}
			if _, verr := rotEv.Canonical(); verr != nil {
				return nil, fmt.Errorf("%w: key_rotation event: %v", ErrInvalid, verr)
			}
			events = append(events, rotEv)
		}
		approvalB64 := base64.StdEncoding.EncodeToString(approvalRaw)
		loc := delegationwriteahead.Locator{
			Type: delegationwriteahead.LocatorActivation, Kind: "caller_registration",
			Fingerprint: fp, PolicySeq: uint64(body.PolicySeq), ApprovalBytes: approvalB64,
		}
		cp, perr := newActivationPending(opts.DataDir, opts.NodeKey, events, loc)
		if perr != nil {
			return nil, perr
		}
		pending = []delegationwriteahead.Pending{*cp}
		callerPending = &cp.Events[0]
		if len(cp.Events) > 1 {
			r := cp.Events[1]
			rotationPending = &r
		}
		if faultAfterPendingWrite != nil {
			if ferr := faultAfterPendingWrite(); ferr != nil {
				return nil, ferr
			}
		}
	}

	// Determine the caller_registration event used by the record.
	if callerPending == nil {
		if recordExists {
			ev, edig, found, aerr := findAuditEvent(opts.DataDir, opts.NodeKey, record.EventID)
			if aerr != nil {
				return nil, aerr
			}
			if !found || edig != record.EventDigest {
				return nil, fmt.Errorf("%w: activation record event is missing from the admin audit", ErrInvalid)
			}
			rawEvent, cerr := ev.Canonical()
			if cerr != nil {
				return nil, cerr
			}
			callerPending = &delegationwriteahead.PendingEvent{Event: ev, Raw: rawEvent, Digest: edig}
		} else {
			return nil, fmt.Errorf("%w: caller_registration pending record is missing", ErrInvalid)
		}
	}

	// Step 2: write the node-signed activation record if absent.
	if !recordExists {
		rec := &ActivationRecord{
			Agent: body.Agent, CallerFingerprint: body.CallerFingerprint, RuleID: body.RuleID,
			ScopeDigest: body.ScopeDigest, ApprovalDigest: body.ApprovalDigest,
			RequestDigest: body.RequestDigest, PolicySeq: body.PolicySeq,
			ApprovalBytes: base64.StdEncoding.EncodeToString(approvalRaw),
			EventID:       callerPending.Event.EventID, EventDigest: callerPending.Digest,
		}
		if callerPending.Event.DetailDigest != detailDigest {
			return nil, fmt.Errorf("%w: pending caller_registration detail digest mismatch", ErrInvalid)
		}
		if err := writeActivationRecord(opts.DataDir, fp, rec, opts.NodeKey); err != nil {
			return nil, err
		}
		record = rec
		recordExists = true
		// Re-read through verification so the result carries the canonical signed record.
		raw, rerr := os.ReadFile(recordPath)
		if rerr != nil {
			return nil, rerr
		}
		verified, _, _, verr := VerifyActivationRecord(raw, opts.NodeKey, opts.PolicyPublicKey)
		if verr != nil {
			return nil, verr
		}
		record = verified
	}

	// Step 3: append every recorded event before retiring the old key or
	// activating the new key.
	//
	// Ordering note: this deliberately appends the audit events before the key
	// movement of step 4, rather than moving keys first. An audit append failure
	// therefore leaves the active key untouched instead of retiring it with no
	// recorded event. The trade-off is that audit events may exist for an
	// interrupted rotation whose key movement has not finished. Recovery
	// semantics: the pending record remains durable until step 5, so a crash
	// between these steps is resumed by rerunning activation or by P4. When
	// the approved caller key is not yet active, both verify the replacement
	// .next key before appending events or moving keys and refuse
	// admin_operation_incomplete without mutating the old active key, the
	// request or the pending record when the replacement is absent or invalid.
	// When the approved key is already active, an unrelated staged .next is
	// left untouched; a matching orphaned .next.pub is reconciled by step 4.
	if len(pending) > 0 {
		if err := appendActivationEvents(opts.DataDir, opts.NodeID, opts.NodeKey, pending); err != nil {
			return nil, err
		}
	} else {
		// Repair-complete path already has the event in the audit; verify it.
		ev, edig, found, aerr := findAuditEvent(opts.DataDir, opts.NodeKey, record.EventID)
		if aerr != nil {
			return nil, aerr
		}
		if !found || edig != record.EventDigest || ev.DetailDigest != detailDigest {
			return nil, fmt.Errorf("%w: activation event missing from admin audit", ErrInvalid)
		}
	}

	// Step 4: retire the old active key, then move .next to active.
	retiredOld, err := moveActivationKeys(opts.DataDir, approval.Agent, fp)
	if err != nil {
		return nil, err
	}

	// Step 5: remove the request and then the pending records.
	if err := removePublishedRequest(opts.DataDir, approval.RequestDigest); err != nil {
		return nil, err
	}
	for i := range pending {
		if pending[i].Path == "" {
			continue
		}
		if err := delegationwriteahead.Remove(pending[i].Path); err != nil {
			return nil, err
		}
	}
	resumed := !firstAttempt
	return activationResult(record, approval, opts, approvalDigest, retiredOld, resumed, repairedNow), nil
}
func activationResult(record *ActivationRecord, approval *delegationfirstprofile.Approval, opts ActivationOptions, approvalDigest, retiredOld string, resumed, repaired bool) *ActivationResult {
	return &ActivationResult{
		Record: record, Approval: approval,
		RecordPath:     ActivationRecordPath(opts.DataDir, record.CallerFingerprint),
		KeyPath:        CallerKeyPath(opts.DataDir, approval.Agent),
		RetiredOldPath: retiredOld, CallerFingerprint: record.CallerFingerprint,
		ApprovalDigest: approvalDigest, RequestDigest: approval.RequestDigest,
		EventID: record.EventID, EventDigest: record.EventDigest,
		Resumed: resumed, Repaired: repaired,
	}
}

func repairRecordFromAudit(opts *ActivationOptions, policy *delegationpolicy.Policy, approval *delegationfirstprofile.Approval, approvalRaw []byte, approvalDigest, fp string) (*ActivationRecord, error) {
	dir, cp := auditPathParts(opts.DataDir)
	records, err := delegationadminaudit.Inspect(dir, cp, opts.NodeKey)
	if err != nil {
		return nil, fmt.Errorf("%w: admin audit: %v", ErrInvalid, err)
	}
	var match *delegationadminaudit.Event
	for _, rec := range records {
		ev := rec.Event
		if ev.Kind != "caller_registration" || ev.ReceiverNode != opts.NodeID || ev.SubjectAgent != approval.Agent {
			continue
		}
		for seq := policy.Seq; seq >= 1; seq-- {
			b := ActivationBody{
				Agent: approval.Agent, CallerFingerprint: fp, RuleID: approval.RuleID,
				ScopeDigest: approval.ScopeDigest, ApprovalDigest: approvalDigest,
				RequestDigest: approval.RequestDigest, PolicySeq: seq,
			}
			detail, derr := bodyDetailDigest(b)
			if derr == nil && detail == ev.DetailDigest {
				cp := ev
				match = &cp
				break
			}
		}
		if match != nil {
			break
		}
	}
	if match == nil {
		return nil, fmt.Errorf("%w: no matching caller_registration audit event for --repair", ErrCallerKeyNotActivated)
	}
	seq := matchPolicySeqForDetail(match.DetailDigest, approval, approvalDigest, fp, policy.Seq)
	if seq == 0 {
		return nil, fmt.Errorf("%w: matching audit event detail digest could not be reconstructed", ErrInvalid)
	}
	rec := &ActivationRecord{
		Agent: approval.Agent, CallerFingerprint: fp, RuleID: approval.RuleID,
		ScopeDigest: approval.ScopeDigest, ApprovalDigest: approvalDigest,
		RequestDigest: approval.RequestDigest, PolicySeq: seq,
		ApprovalBytes: base64.StdEncoding.EncodeToString(approvalRaw),
		EventID:       match.EventID, EventDigest: "",
	}
	evDigest, derr := match.Digest()
	if derr != nil {
		return nil, derr
	}
	rec.EventDigest = evDigest
	if err := writeActivationRecord(opts.DataDir, fp, rec, opts.NodeKey); err != nil {
		return nil, err
	}
	raw, rerr := os.ReadFile(ActivationRecordPath(opts.DataDir, fp))
	if rerr != nil {
		return nil, rerr
	}
	verified, _, _, verr := VerifyActivationRecord(raw, opts.NodeKey, opts.PolicyPublicKey)
	if verr != nil {
		return nil, verr
	}
	return verified, nil
}

func matchPolicySeqForDetail(detailDigest string, approval *delegationfirstprofile.Approval, approvalDigest, fp string, maxSeq int64) int64 {
	for seq := maxSeq; seq >= 1; seq-- {
		detail, err := bodyDetailDigest(ActivationBody{
			Agent: approval.Agent, CallerFingerprint: fp, RuleID: approval.RuleID,
			ScopeDigest: approval.ScopeDigest, ApprovalDigest: approvalDigest,
			RequestDigest: approval.RequestDigest, PolicySeq: seq,
		})
		if err == nil && detail == detailDigest {
			return seq
		}
	}
	return 0
}
