// Package delegationissuer implements issuer key rotation activation for the
// protected delegation operator enablement design (sections 5.1, 10.2 and
// 11.1). The staged .next private key is never parsed by any loader; only the
// offline activation command (and P4 resolution of its pending record) reads
// it to verify and install the successor.
package delegationissuer

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	"github.com/mmini-bot/a2a/internal/secretfile"
)

var (
	ErrInvalid                  = errors.New("invalid issuer rotation")
	ErrStagedConflict           = fmt.Errorf("%w: issuer key conflict", ErrInvalid)
	ErrIssuerKeyNotActivated    = errors.New("issuer_key_not_activated")
	ErrAdminOperationIncomplete = errors.New("admin_operation_incomplete")
)

// IncompleteError names the pending issuer rotation operation that must be
// rerun before the node may start.
type IncompleteError struct {
	Reason string
	Detail string
}

func (e *IncompleteError) Error() string {
	if e == nil {
		return ""
	}
	msg := "pending issuer key rotation requires `a2a protected issuer activate --reason " + e.Reason + "`"
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	return msg
}

func (e *IncompleteError) Unwrap() error { return ErrAdminOperationIncomplete }

// Test fault seams. Nothing in production installs them.
var (
	faultAfterPendingWrite    func() error
	faultAfterKeyMutation     func() error
	faultAfterEventAppend     func() error
	faultAfterRetireOld       func() error
	faultAfterStageRename     func() error
	faultBeforePendingRemoval func() error
)

// InjectFaultAfterPendingWrite installs a test fault seam.
func InjectFaultAfterPendingWrite(fn func() error) func() {
	prev := faultAfterPendingWrite
	faultAfterPendingWrite = fn
	return func() { faultAfterPendingWrite = prev }
}

// InjectFaultAfterKeyMutation installs a test fault seam that fires after the
// old issuer key is retired and the staged successor is installed (including
// public-key reconciliation), before the rotation event is appended.
func InjectFaultAfterKeyMutation(fn func() error) func() {
	prev := faultAfterKeyMutation
	faultAfterKeyMutation = fn
	return func() { faultAfterKeyMutation = prev }
}

// InjectFaultAfterEventAppend installs a test fault seam.
func InjectFaultAfterEventAppend(fn func() error) func() {
	prev := faultAfterEventAppend
	faultAfterEventAppend = fn
	return func() { faultAfterEventAppend = prev }
}

// InjectFaultAfterRetireOld installs a test fault seam.
func InjectFaultAfterRetireOld(fn func() error) func() {
	prev := faultAfterRetireOld
	faultAfterRetireOld = fn
	return func() { faultAfterRetireOld = prev }
}

// InjectFaultAfterStageRename installs a test fault seam.
func InjectFaultAfterStageRename(fn func() error) func() {
	prev := faultAfterStageRename
	faultAfterStageRename = fn
	return func() { faultAfterStageRename = prev }
}

// InjectFaultBeforePendingRemoval installs a test fault seam.
func InjectFaultBeforePendingRemoval(fn func() error) func() {
	prev := faultBeforePendingRemoval
	faultBeforePendingRemoval = fn
	return func() { faultBeforePendingRemoval = prev }
}

func keysDir(dataDir string) string    { return filepath.Join(dataDir, "keys") }
func retiredDir(dataDir string) string { return filepath.Join(dataDir, "keys", "retired") }

// IssuerKeyPath is keys/delegation-issuer.ed25519.
func IssuerKeyPath(dataDir string) string {
	return filepath.Join(keysDir(dataDir), "delegation-issuer.ed25519")
}

// IssuerPubPath is keys/delegation-issuer.ed25519.pub.
func IssuerPubPath(dataDir string) string {
	return filepath.Join(keysDir(dataDir), "delegation-issuer.ed25519.pub")
}

// IssuerNextKeyPath is keys/delegation-issuer.next.ed25519.
func IssuerNextKeyPath(dataDir string) string {
	return filepath.Join(keysDir(dataDir), "delegation-issuer.next.ed25519")
}

// IssuerNextPubPath is keys/delegation-issuer.next.pub.
func IssuerNextPubPath(dataDir string) string {
	return filepath.Join(keysDir(dataDir), "delegation-issuer.next.pub")
}

// RetiredKeyPath is keys/retired/<fingerprint>.ed25519.
func RetiredKeyPath(dataDir, fingerprint string) string {
	return filepath.Join(retiredDir(dataDir), fingerprint+".ed25519")
}

// RetiredPubPath is keys/retired/<fingerprint>.pub.
func RetiredPubPath(dataDir, fingerprint string) string {
	return filepath.Join(retiredDir(dataDir), fingerprint+".pub")
}

// RotationDetailDigest is the detail digest of the issuer key_rotation event:
// SHA-256 of JCS {from_fingerprint, to_fingerprint}.
func RotationDetailDigest(fromFP, toFP string) (string, error) {
	if !validFingerprint(fromFP) || !validFingerprint(toFP) || fromFP == toFP {
		return "", fmt.Errorf("%w: invalid rotation fingerprints", ErrInvalid)
	}
	raw, err := jcs.Marshal(struct {
		FromFingerprint string `json:"from_fingerprint"`
		ToFingerprint   string `json:"to_fingerprint"`
	}{fromFP, toFP})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func validFingerprint(s string) bool {
	if len(s) != len("sha256:")+32 || !strings.HasPrefix(s, "sha256:") {
		return false
	}
	_, err := hex.DecodeString(s[len("sha256:"):])
	return err == nil && strings.ToLower(s) == s
}

// RotationEventID is the deterministic UUIDv7 event identifier of an issuer
// key_rotation event, derived from both fingerprints.
func RotationEventID(oldFP, newFP string) (string, error) {
	if !validFingerprint(oldFP) || !validFingerprint(newFP) || oldFP == newFP {
		return "", fmt.Errorf("%w: invalid rotation fingerprints", ErrInvalid)
	}
	sum := sha256.Sum256([]byte("delegation-issuer-key-rotation-v1\n" + oldFP + "\n" + newFP))
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func loadProtectedKey(path string) (ed25519.PrivateKey, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrStagedConflict, path)
	}
	if _, err := secretfile.Check(path, secretfile.Key); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrStagedConflict, path, err)
	}
	priv, err := identity.LoadEd25519(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrStagedConflict, path, err)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: %s is not an Ed25519 key", ErrStagedConflict, path)
	}
	return priv, nil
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

func loadPublicIfExists(path string) (ed25519.PublicKey, bool, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if !fi.Mode().IsRegular() {
		return nil, true, fmt.Errorf("%w: %s is not a regular file", ErrStagedConflict, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, true, err
	}
	pub, err := identity.ParseSignKey(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, true, fmt.Errorf("%w: %s: %v", ErrStagedConflict, path, err)
	}
	return pub, true, nil
}

func auditPathParts(dataDir string) (dir, cp string) {
	return filepath.Join(dataDir, "state", "delegation-admin-audit"),
		filepath.Join(dataDir, "protected", "delegation-admin-audit.head")
}

func loadPolicyRule(opts ActivationOptions) (*delegationpolicy.Policy, *delegationpolicy.Rule, error) {
	ps, err := delegationpolicy.OpenStore(
		filepath.Join(opts.DataDir, "state", "delegation-policy"),
		filepath.Join(opts.DataDir, "protected", "delegation-policy.head"),
		opts.NodeKey, opts.PolicyPublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: policy store: %v", ErrInvalid, err)
	}
	ps.SetNodeID(opts.NodeID)
	policy, herr := ps.VerifiedHead()
	closeErr := ps.Close()
	if herr != nil || policy == nil {
		if herr == nil {
			herr = errors.New("missing delegation policy head")
		}
		return nil, nil, fmt.Errorf("%w: policy head: %v", ErrInvalid, herr)
	}
	if closeErr != nil {
		return nil, nil, fmt.Errorf("%w: policy close: %v", ErrInvalid, closeErr)
	}
	var found *delegationpolicy.Rule
	for i := range policy.Rules {
		r := &policy.Rules[i]
		matches := opts.IssuerRuleID != "" && r.RuleID == opts.IssuerRuleID
		if opts.IssuerRuleID == "" && r.Enabled && r.Issuer == opts.NodeID && r.StatusNode == opts.NodeID {
			matches = true
		}
		if matches {
			if found != nil {
				return nil, nil, fmt.Errorf("%w: duplicate issuer rule", ErrInvalid)
			}
			found = r
		}
	}
	if found == nil {
		return nil, nil, fmt.Errorf("%w: no issuer rule configured for this node", ErrInvalid)
	}
	if !found.Enabled || found.Issuer != opts.NodeID || found.StatusNode != opts.NodeID {
		return nil, nil, fmt.Errorf("%w: issuer rule %q is not enabled for this node", ErrInvalid, found.RuleID)
	}
	if opts.StatusRuleID != "" && opts.StatusRuleID != found.RuleID {
		return nil, nil, fmt.Errorf("%w: configured delegation_status_rule_id %q does not match issuer rule %q",
			ErrInvalid, opts.StatusRuleID, found.RuleID)
	}
	return policy, found, nil
}

// ActivationOptions configures offline issuer key activation on I.
type ActivationOptions struct {
	DataDir         string
	NodeID          string
	NodeKey         ed25519.PrivateKey
	PolicyPublicKey ed25519.PublicKey
	Reason          string
	StatusRuleID    string
	IssuerRuleID    string
	Now             time.Time
}

// ActivationResult reports the completed or resumed activation.
type ActivationResult struct {
	FromFingerprint string
	ToFingerprint   string
	EventID         string
	EventDigest     string
	RetiredOldPath  string
	KeyPath         string
	PublicPath      string
	Resumed         bool
	AlreadyActive   bool
}

func pendingIsIssuer(p *delegationwriteahead.Pending, nodeID string) bool {
	if p == nil || p.Event == nil || p.Record.Locator.Type != delegationwriteahead.LocatorActivation {
		return false
	}
	ev := p.Event
	return ev.Kind == "key_rotation" && ev.SubjectAgent == "" && ev.SubjectNode == nodeID &&
		ev.ReceiverNode == nodeID && p.Record.Locator.Kind == "key_rotation"
}

func pendingForFingerprint(dataDir string, nodeKey ed25519.PrivateKey, nodeID, fp string) ([]delegationwriteahead.Pending, error) {
	all, err := delegationwriteahead.ReadAll(dataDir, nodeKey)
	if err != nil {
		return nil, err
	}
	var out []delegationwriteahead.Pending
	for i := range all {
		if pendingIsIssuer(&all[i], nodeID) && all[i].Record.Locator.Fingerprint == fp {
			out = append(out, all[i])
		}
	}
	return out, nil
}

func nodeFingerprint(priv ed25519.PrivateKey) string {
	return identity.Fingerprint(priv.Public().(ed25519.PublicKey))
}

func validatePending(p *delegationwriteahead.Pending, nodeID string, nodeKey ed25519.PrivateKey, policy *delegationpolicy.Policy, oldFP, newFP string) error {
	if p == nil || p.Event == nil {
		return fmt.Errorf("%w: pending issuer rotation record has no event", ErrInvalid)
	}
	ev := p.Event
	loc := p.Record.Locator
	if !pendingIsIssuer(p, nodeID) {
		return fmt.Errorf("%w: pending record is not an issuer key rotation", ErrInvalid)
	}
	if loc.Fingerprint != newFP {
		return fmt.Errorf("%w: pending issuer rotation names fingerprint %s, want %s", ErrInvalid, loc.Fingerprint, newFP)
	}
	if ev.ActorKID != nodeFingerprint(nodeKey) || ev.Domain != policy.Domain {
		return fmt.Errorf("%w: pending issuer rotation event identity or domain mismatch", ErrInvalid)
	}
	if !delegationadminaudit.ValidReason(ev.Reason) || ev.EventTime == "" {
		return fmt.Errorf("%w: pending issuer rotation event fields invalid", ErrInvalid)
	}
	detail, err := RotationDetailDigest(oldFP, newFP)
	if err != nil {
		return err
	}
	if ev.DetailDigest != detail {
		return fmt.Errorf("%w: pending issuer rotation detail digest does not match %s -> %s", ErrInvalid, oldFP, newFP)
	}
	wantID, err := RotationEventID(oldFP, newFP)
	if err != nil {
		return err
	}
	if ev.EventID != wantID {
		return fmt.Errorf("%w: pending issuer rotation event id mismatch", ErrInvalid)
	}
	return nil
}

func newRotationPending(dataDir, nodeID string, nodeKey ed25519.PrivateKey, policy *delegationpolicy.Policy, oldFP, newFP, reason string, now time.Time) (*delegationwriteahead.Pending, *delegationadminaudit.Event, error) {
	detail, err := RotationDetailDigest(oldFP, newFP)
	if err != nil {
		return nil, nil, err
	}
	id, err := RotationEventID(oldFP, newFP)
	if err != nil {
		return nil, nil, err
	}
	ev := &delegationadminaudit.Event{
		V: 1, Type: delegationadminaudit.EventType, EventID: id,
		EventTime: ids.Format(now), ReceiverNode: nodeID,
		ActorKID: nodeFingerprint(nodeKey), Kind: "key_rotation", Domain: policy.Domain,
		SubjectNode: nodeID, SubjectAgent: "", Reason: reason, DetailDigest: detail,
	}
	raw, err := ev.Canonical()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: key_rotation event: %v", ErrInvalid, err)
	}
	loc := delegationwriteahead.Locator{
		Type: delegationwriteahead.LocatorActivation, Kind: "key_rotation",
		Fingerprint: newFP, PolicySeq: uint64(policy.Seq),
	}
	_, recRaw, err := delegationwriteahead.NewRecord(raw, loc, nodeKey)
	if err != nil {
		return nil, nil, err
	}
	if err := delegationwriteahead.Write(dataDir, id, recRaw); err != nil {
		return nil, nil, err
	}
	decoded, err := delegationwriteahead.Decode(recRaw, id+".json", nodeKey)
	if err != nil {
		return nil, nil, err
	}
	decoded.Path = delegationwriteahead.Path(dataDir, id)
	return &decoded, ev, nil
}

// recordRotationEventConflict appends the section 5.1 integrity_failure event
// for a pending rotation event whose recorded bytes conflict with the audit.
func recordRotationEventConflict(stream *delegationadminaudit.Stream, nodeID string, nodeKey ed25519.PrivateKey, p *delegationwriteahead.Pending) error {
	actor := nodeFingerprint(nodeKey)
	detail := p.Event.DetailDigest
	if detail == "" {
		detail = p.Digest
	}
	ev, nerr := delegationadminaudit.NewIntegrityFailureEvent(nodeID, actor,
		"protected-delegation", "integrity_failure", detail, p.Event.EventTime,
		"issuer_rotation_pending_event_conflict\n"+p.Event.EventID)
	if nerr != nil {
		return nerr
	}
	if _, aerr := stream.Append(*ev); aerr != nil && !errors.Is(aerr, delegationadminaudit.ErrConflict) {
		return aerr
	}
	return nil
}

func appendRotationEvent(dataDir, nodeID string, nodeKey ed25519.PrivateKey, p *delegationwriteahead.Pending) (bool, error) {
	if p == nil || p.Event == nil {
		return false, fmt.Errorf("%w: pending issuer rotation record has no event", ErrInvalid)
	}
	dir, cp := auditPathParts(dataDir)
	stream, err := delegationadminaudit.Open(dir, cp, nodeKey)
	if err != nil {
		return false, fmt.Errorf("%w: admin audit: %v", ErrInvalid, err)
	}
	appended := false
	appendErr := func() error {
		existing, found, lerr := stream.LookupDigest(p.Event.EventID)
		if lerr != nil {
			return lerr
		}
		if found {
			if existing == p.Digest {
				return nil
			}
			if cerr := recordRotationEventConflict(stream, nodeID, nodeKey, p); cerr != nil {
				return cerr
			}
			return fmt.Errorf("%w: %w: issuer rotation pending event %s conflicts with recorded bytes",
				ErrInvalid, delegationadminaudit.ErrConflict, p.Event.EventID)
		}
		if _, aerr := stream.Append(*p.Event); aerr != nil {
			return aerr
		}
		appended = true
		if faultAfterEventAppend != nil {
			if ferr := faultAfterEventAppend(); ferr != nil {
				return ferr
			}
		}
		return nil
	}()
	closeErr := stream.Close()
	if appendErr != nil {
		return appended, appendErr
	}
	if closeErr != nil {
		return appended, closeErr
	}
	return appended, nil
}

func findRetiredMatchingDetail(dataDir, newFP, detail string) (string, error) {
	entries, err := os.ReadDir(retiredDir(dataDir))
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var found string
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".ed25519") {
			continue
		}
		fp := strings.TrimSuffix(name, ".ed25519")
		if !validFingerprint(fp) {
			continue
		}
		d, derr := RotationDetailDigest(fp, newFP)
		if derr != nil || d != detail {
			continue
		}
		priv, lerr := loadProtectedKey(filepath.Join(retiredDir(dataDir), name))
		if lerr != nil {
			return "", lerr
		}
		if identity.Fingerprint(priv.Public().(ed25519.PublicKey)) != fp {
			continue
		}
		if found != "" && found != fp {
			return "", fmt.Errorf("%w: multiple retired keys match rotation detail digest", ErrStagedConflict)
		}
		found = fp
	}
	return found, nil
}

func findRetiredPredecessor(dataDir, newFP string) (string, error) {
	entries, err := os.ReadDir(retiredDir(dataDir))
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var found string
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".ed25519") {
			continue
		}
		fp := strings.TrimSuffix(name, ".ed25519")
		if fp == newFP || !validFingerprint(fp) {
			continue
		}
		priv, lerr := loadProtectedKey(filepath.Join(retiredDir(dataDir), name))
		if lerr != nil {
			return "", lerr
		}
		if identity.Fingerprint(priv.Public().(ed25519.PublicKey)) != fp {
			continue
		}
		if found != "" && found != fp {
			return "", nil
		}
		found = fp
	}
	return found, nil
}

func reconcilePublic(dataDir, oldFP, newFP string, newPub ed25519.PublicKey) error {
	if err := os.MkdirAll(retiredDir(dataDir), 0o700); err != nil {
		return err
	}
	activePubPath := IssuerPubPath(dataDir)
	stagedPubPath := IssuerNextPubPath(dataDir)
	newSign := identity.SignKeyString(newPub)
	activePub, activePubExists, err := loadPublicIfExists(activePubPath)
	if err != nil {
		return err
	}
	if activePubExists && identity.Fingerprint(activePub) != newFP {
		oldPubFP := identity.Fingerprint(activePub)
		if oldFP == "" {
			oldFP = oldPubFP
		}
		dest := RetiredPubPath(dataDir, oldPubFP)
		if _, lerr := os.Lstat(dest); lerr == nil {
			// A previous attempt already retained the retired public key.
			if rerr := os.Remove(activePubPath); rerr != nil && !os.IsNotExist(rerr) {
				return rerr
			}
			if _, serr := fsutil.SyncDir(keysDir(dataDir)); serr != nil {
				return serr
			}
			activePubExists = false
		} else if os.IsNotExist(lerr) {
			if rerr := os.Rename(activePubPath, dest); rerr != nil {
				return rerr
			}
			if _, serr := fsutil.SyncDir(keysDir(dataDir)); serr != nil {
				return serr
			}
			if _, serr := fsutil.SyncDir(retiredDir(dataDir)); serr != nil {
				return serr
			}
			activePubExists = false
		} else {
			return lerr
		}
	}
	stagedPub, stagedPubExists, err := loadPublicIfExists(stagedPubPath)
	if err != nil {
		return err
	}
	if stagedPubExists {
		if identity.Fingerprint(stagedPub) != newFP {
			return fmt.Errorf("%w: %w: staged issuer public key does not match rule issuer_key", ErrStagedConflict, delegationadminaudit.ErrConflict)
		}
		if activePubExists && activePub != nil && identity.Fingerprint(activePub) == newFP {
			if rerr := os.Remove(stagedPubPath); rerr != nil && !os.IsNotExist(rerr) {
				return rerr
			}
			if _, serr := fsutil.SyncDir(keysDir(dataDir)); serr != nil {
				return serr
			}
		} else {
			if rerr := os.Rename(stagedPubPath, activePubPath); rerr != nil {
				return rerr
			}
			if _, serr := fsutil.SyncDir(keysDir(dataDir)); serr != nil {
				return serr
			}
			activePubExists = true
		}
	}
	if !activePubExists {
		if _, werr := fsutil.WriteFileAtomic(activePubPath, []byte(newSign+"\n"), 0o644); werr != nil {
			return werr
		}
	} else {
		cur, exists, cerr := loadPublicIfExists(activePubPath)
		if cerr != nil {
			return cerr
		}
		if !exists || identity.Fingerprint(cur) != newFP {
			if _, werr := fsutil.WriteFileAtomic(activePubPath, []byte(newSign+"\n"), 0o644); werr != nil {
				return werr
			}
		}
	}
	return nil
}

func moveIssuerKeys(dataDir string, activeExists bool, activeFP, oldFP, newFP string, newPub ed25519.PublicKey) (retiredOld string, err error) {
	activePath := IssuerKeyPath(dataDir)
	stagedPath := IssuerNextKeyPath(dataDir)
	if activeExists && activeFP == newFP {
		if err := reconcilePublic(dataDir, oldFP, newFP, newPub); err != nil {
			return "", err
		}
		if oldFP != "" {
			if _, lerr := os.Lstat(RetiredKeyPath(dataDir, oldFP)); lerr == nil {
				retiredOld = RetiredKeyPath(dataDir, oldFP)
			}
		}
		return retiredOld, nil
	}
	stagedPriv, stagedExists, err := loadKeyIfExists(stagedPath)
	if err != nil {
		return "", err
	}
	if stagedExists && identity.Fingerprint(stagedPriv.Public().(ed25519.PublicKey)) != newFP {
		return "", fmt.Errorf("%w: staged issuer key does not match rule issuer_key", ErrStagedConflict)
	}
	if activeExists {
		oldFP = activeFP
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
		if _, serr := fsutil.SyncDir(keysDir(dataDir)); serr != nil {
			return "", serr
		}
		if _, serr := fsutil.SyncDir(retiredDir(dataDir)); serr != nil {
			return "", serr
		}
		retiredOld = dest
		if faultAfterRetireOld != nil {
			if ferr := faultAfterRetireOld(); ferr != nil {
				return retiredOld, ferr
			}
		}
		activeExists = false
	}
	if !activeExists {
		if !stagedExists {
			return retiredOld, fmt.Errorf("%w: staged issuer key is missing", ErrStagedConflict)
		}
		if err := os.Rename(stagedPath, activePath); err != nil {
			return retiredOld, err
		}
		if _, serr := fsutil.SyncDir(keysDir(dataDir)); serr != nil {
			return retiredOld, serr
		}
		if faultAfterStageRename != nil {
			if ferr := faultAfterStageRename(); ferr != nil {
				return retiredOld, ferr
			}
		}
	}
	activePriv, activeNow, err := loadKeyIfExists(activePath)
	if err != nil {
		return retiredOld, err
	}
	if !activeNow || identity.Fingerprint(activePriv.Public().(ed25519.PublicKey)) != newFP {
		return retiredOld, fmt.Errorf("%w: active issuer key does not match rule issuer_key", ErrStagedConflict)
	}
	if err := reconcilePublic(dataDir, oldFP, newFP, newPub); err != nil {
		return retiredOld, err
	}
	return retiredOld, nil
}

func nowOf(opts ActivationOptions) time.Time {
	if !opts.Now.IsZero() {
		return opts.Now.UTC()
	}
	return time.Now().UTC()
}

// Activate performs or resumes issuer key activation on I (design 10.2).
func Activate(opts ActivationOptions) (*ActivationResult, error) {
	if opts.DataDir == "" || !identity.ValidNodeID(opts.NodeID) ||
		len(opts.NodeKey) != ed25519.PrivateKeySize || len(opts.PolicyPublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: data dir, node identity and policy key are required", ErrInvalid)
	}
	if !delegationadminaudit.ValidReason(opts.Reason) {
		return nil, fmt.Errorf("%w: --reason must match [a-z0-9_]{1,64}", ErrInvalid)
	}
	policy, rule, err := loadPolicyRule(opts)
	if err != nil {
		return nil, err
	}
	newPub, err := identity.ParseSignKey(rule.IssuerKey)
	if err != nil {
		return nil, fmt.Errorf("%w: rule issuer_key: %v", ErrInvalid, err)
	}
	newFP := identity.Fingerprint(newPub)
	activePath := IssuerKeyPath(opts.DataDir)
	activePriv, activeExists, err := loadKeyIfExists(activePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			activeExists = false
		} else {
			return nil, err
		}
	}
	activeFP := ""
	if activeExists {
		activeFP = identity.Fingerprint(activePriv.Public().(ed25519.PublicKey))
	}
	nextPub, nextPubExists, err := loadPublicIfExists(IssuerNextPubPath(opts.DataDir))
	if err != nil {
		return nil, err
	}
	// Pending issuer rotation records for this successor (idempotent resume).
	pending, err := pendingForFingerprint(opts.DataDir, opts.NodeKey, opts.NodeID, newFP)
	if err != nil {
		return nil, err
	}
	if len(pending) > 1 {
		return nil, fmt.Errorf("%w: multiple pending issuer rotation records", ErrInvalid)
	}
	var p *delegationwriteahead.Pending
	if len(pending) == 1 {
		p = &pending[0]
	}
	var oldFP string
	if activeExists && activeFP != newFP {
		oldFP = activeFP
	} else if activeExists && activeFP == newFP {
		if p != nil {
			oldFP, err = findRetiredMatchingDetail(opts.DataDir, newFP, p.Event.DetailDigest)
			if err != nil {
				return nil, err
			}
		}
	} else {
		// Active key is absent: only a pending rotation may recover the old
		// fingerprint from the retained retired key matching the detail digest.
		if p == nil {
			return nil, fmt.Errorf("%w: active issuer key is missing", ErrStagedConflict)
		}
		oldFP, err = findRetiredMatchingDetail(opts.DataDir, newFP, p.Event.DetailDigest)
		if err != nil {
			return nil, err
		}
		if oldFP == "" {
			return nil, fmt.Errorf("%w: active issuer key is missing and no retired predecessor matches", ErrStagedConflict)
		}
	}
	if p != nil {
		if err := validatePending(p, opts.NodeID, opts.NodeKey, policy, oldFP, newFP); err != nil {
			return nil, err
		}
	}
	existedPending := p != nil
	if activeExists && activeFP == newFP {
		if nextPubExists && identity.Fingerprint(nextPub) != newFP {
			return nil, fmt.Errorf("%w: installed policy names the active issuer key while a different staged key exists; install a successor policy before activating it", ErrInvalid)
		}
		if oldFP == "" {
			if fp, ferr := findRetiredPredecessor(opts.DataDir, newFP); ferr == nil {
				oldFP = fp
			}
		}
		// Complete any interrupted public-key rename and event publication.
		if err := reconcilePublic(opts.DataDir, oldFP, newFP, newPub); err != nil {
			return nil, err
		}
		res := &ActivationResult{
			FromFingerprint: oldFP, ToFingerprint: newFP,
			KeyPath: activePath, PublicPath: IssuerPubPath(opts.DataDir),
			Resumed: true, AlreadyActive: p == nil,
		}
		if p != nil {
			if _, err := appendRotationEvent(opts.DataDir, opts.NodeID, opts.NodeKey, p); err != nil {
				return nil, err
			}
			if err := delegationwriteahead.Remove(p.Path); err != nil {
				return nil, err
			}
			res.EventID, res.EventDigest = p.Event.EventID, p.Digest
			if oldFP != "" {
				if _, lerr := os.Lstat(RetiredKeyPath(opts.DataDir, oldFP)); lerr == nil {
					res.RetiredOldPath = RetiredKeyPath(opts.DataDir, oldFP)
				}
			}
		}
		return res, nil
	}
	if activeExists && oldFP == activeFP {
		// A staged key must exist and match the named successor.
		stagedPriv, stagedExists, serr := loadKeyIfExists(IssuerNextKeyPath(opts.DataDir))
		if serr != nil {
			return nil, serr
		}
		if !nextPubExists {
			return nil, fmt.Errorf("%w: staged issuer public key %s is missing", ErrStagedConflict, IssuerNextPubPath(opts.DataDir))
		}
		if identity.Fingerprint(nextPub) != newFP {
			return nil, fmt.Errorf("%w: staged issuer public key does not match installed policy issuer_key", ErrStagedConflict)
		}
		if !stagedExists {
			return nil, fmt.Errorf("%w: staged issuer private key %s is missing", ErrStagedConflict, IssuerNextKeyPath(opts.DataDir))
		}
		if identity.Fingerprint(stagedPriv.Public().(ed25519.PublicKey)) != newFP {
			return nil, fmt.Errorf("%w: staged issuer private key does not match installed policy issuer_key", ErrStagedConflict)
		}
		if p == nil {
			if err := delegationfirstprofile.CheckLocalKeys(policy, delegationfirstprofile.CheckOptions{
				Mode: "normal", NodeID: opts.NodeID, DataDir: opts.DataDir, NodeKey: opts.NodeKey,
				StatusRuleID: opts.StatusRuleID, IssuerRuleID: opts.IssuerRuleID,
			}); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
			}
		}
	}
	// Partial resume after the old key was retired and before the staged key
	// was renamed: require the staged private/public pair matching the policy.
	if !activeExists {
		stagedPriv, stagedExists, serr := loadKeyIfExists(IssuerNextKeyPath(opts.DataDir))
		if serr != nil {
			return nil, serr
		}
		if !stagedExists || identity.Fingerprint(stagedPriv.Public().(ed25519.PublicKey)) != newFP {
			return nil, fmt.Errorf("%w: staged issuer private key is missing or does not match installed policy issuer_key", ErrStagedConflict)
		}
		if !nextPubExists || identity.Fingerprint(nextPub) != newFP {
			return nil, fmt.Errorf("%w: staged issuer public key is missing or does not match installed policy issuer_key", ErrStagedConflict)
		}
	}
	if p == nil {
		// Build and durably record the pending key_rotation event before any
		// key material moves. The mutation runs before the audit append so a
		// crash or rename failure cannot publish an event describing an
		// activation that has not occurred.
		np, _, nerr := newRotationPending(opts.DataDir, opts.NodeID, opts.NodeKey, policy, oldFP, newFP, opts.Reason, nowOf(opts))
		if nerr != nil {
			return nil, nerr
		}
		p = np
		if faultAfterPendingWrite != nil {
			if ferr := faultAfterPendingWrite(); ferr != nil {
				return nil, ferr
			}
		}
	} else {
		// Revalidate the replacement before any mutation.
		stagedPriv, stagedExists, serr := loadKeyIfExists(IssuerNextKeyPath(opts.DataDir))
		if serr != nil {
			return nil, serr
		}
		if activeExists && activeFP != newFP {
			if !stagedExists || identity.Fingerprint(stagedPriv.Public().(ed25519.PublicKey)) != newFP {
				return nil, fmt.Errorf("%w: staged issuer private key is missing or does not match", ErrStagedConflict)
			}
			if !nextPubExists || identity.Fingerprint(nextPub) != newFP {
				return nil, fmt.Errorf("%w: staged issuer public key is missing or does not match", ErrStagedConflict)
			}
		}
	}
	retiredOld, err := moveIssuerKeys(opts.DataDir, activeExists, activeFP, oldFP, newFP, newPub)
	if err != nil {
		return nil, err
	}
	if faultAfterKeyMutation != nil {
		if ferr := faultAfterKeyMutation(); ferr != nil {
			return nil, ferr
		}
	}
	if _, err := appendRotationEvent(opts.DataDir, opts.NodeID, opts.NodeKey, p); err != nil {
		return nil, err
	}
	if faultBeforePendingRemoval != nil {
		if ferr := faultBeforePendingRemoval(); ferr != nil {
			return nil, ferr
		}
	}
	if err := delegationwriteahead.Remove(p.Path); err != nil {
		return nil, err
	}
	return &ActivationResult{
		FromFingerprint: oldFP, ToFingerprint: newFP,
		EventID: p.Event.EventID, EventDigest: p.Digest,
		RetiredOldPath: retiredOld, KeyPath: activePath, PublicPath: IssuerPubPath(opts.DataDir),
		Resumed: existedPending,
	}, nil
}

// ResolveOptions configures P4 resolution of issuer rotation pending records.
type ResolveOptions struct {
	DataDir string
	NodeID  string
	NodeKey ed25519.PrivateKey
	Warn    func(string)
}

func (o ResolveOptions) warn(msg string) {
	if o.Warn != nil {
		o.Warn(msg)
	}
}

// ResolvePending resolves pending issuer rotation records in P4. A complete
// key move gets its recorded event appended and the pending record removed; an
// absent mutation with no event is discarded and logged; a partial multi-step
// operation returns IncompleteError so startup refuses naming the rerun
// command, exactly as section 5.1 requires.
func ResolvePending(opts ResolveOptions) (bool, error) {
	all, err := delegationwriteahead.ReadAll(opts.DataDir, opts.NodeKey)
	if err != nil {
		return false, err
	}
	changed := false
	// Process each issuer rotation record in directory order.
	for i := range all {
		p := &all[i]
		if !pendingIsIssuer(p, opts.NodeID) {
			continue
		}
		newFP := p.Record.Locator.Fingerprint
		if !validFingerprint(newFP) {
			return changed, fmt.Errorf("%w: pending issuer rotation locator fingerprint", ErrInvalid)
		}
		activePriv, activeExists, aerr := loadKeyIfExists(IssuerKeyPath(opts.DataDir))
		if aerr != nil {
			return changed, aerr
		}
		activeFP := ""
		if activeExists {
			activeFP = identity.Fingerprint(activePriv.Public().(ed25519.PublicKey))
		}
		oldFP, derr := findRetiredMatchingDetail(opts.DataDir, newFP, p.Event.DetailDigest)
		if derr != nil {
			return changed, derr
		}
		if activeExists && activeFP != newFP {
			if oldFP != "" && oldFP != activeFP {
				return changed, fmt.Errorf("%w: pending issuer rotation predecessor mismatch", ErrInvalid)
			}
			oldFP = activeFP
		}
		eventPresent := false
		dir, cp := auditPathParts(opts.DataDir)
		stream, oerr := delegationadminaudit.Open(dir, cp, opts.NodeKey)
		if oerr != nil {
			return changed, fmt.Errorf("%w: admin audit: %v", ErrInvalid, oerr)
		}
		existing, found, lerr := stream.LookupDigest(p.Event.EventID)
		if lerr != nil {
			_ = stream.Close()
			return changed, lerr
		}
		if found && existing != p.Digest {
			cerr := recordRotationEventConflict(stream, opts.NodeID, opts.NodeKey, p)
			closeErr := stream.Close()
			if cerr != nil {
				return changed, cerr
			}
			if closeErr != nil {
				return changed, closeErr
			}
			return changed, fmt.Errorf("%w: %w: pending issuer rotation event %s conflicts with recorded bytes",
				ErrInvalid, delegationadminaudit.ErrConflict, p.Event.EventID)
		}
		if cerr := stream.Close(); cerr != nil {
			return changed, cerr
		}
		if found {
			eventPresent = true
		}
		newActive := activeExists && activeFP == newFP
		retiredPresent := false
		if oldFP != "" {
			if _, lerr := os.Lstat(RetiredKeyPath(opts.DataDir, oldFP)); lerr == nil {
				retiredPresent = true
			} else if !os.IsNotExist(lerr) {
				return changed, lerr
			}
		}
		switch {
		case newActive:
			// Mutation is present. Require a verified retired predecessor that
			// matches the recorded rotation before completing the public-key
			// reconciliation, event publication and pending removal.
			if oldFP == "" || !retiredPresent {
				return changed, fmt.Errorf("%w: pending issuer rotation completion requires a verified retired predecessor matching the recorded rotation", ErrInvalid)
			}
			if d, derr := RotationDetailDigest(oldFP, newFP); derr != nil || d != p.Event.DetailDigest {
				return changed, fmt.Errorf("%w: pending issuer rotation predecessor does not match the recorded rotation", ErrInvalid)
			}
			if activePriv == nil {
				return changed, fmt.Errorf("%w: pending issuer rotation active successor key is unavailable", ErrInvalid)
			}
			if rerr := reconcilePublic(opts.DataDir, oldFP, newFP, activePriv.Public().(ed25519.PublicKey)); rerr != nil {
				return changed, rerr
			}
			if !eventPresent {
				if _, serr := appendRotationEvent(opts.DataDir, opts.NodeID, opts.NodeKey, p); serr != nil {
					return changed, serr
				}
			}
			if rerr := delegationwriteahead.Remove(p.Path); rerr != nil {
				return changed, rerr
			}
			changed = true
		case activeExists && !newActive:
			if eventPresent {
				return changed, &IncompleteError{Reason: p.Event.Reason, Detail: "key_rotation event is recorded but the successor key has not been installed"}
			}
			// Only discard the pending record when the active key is the
			// recorded predecessor of this rotation; an unrelated active key
			// must not be mistaken for an absent mutation.
			if d, derr := RotationDetailDigest(activeFP, newFP); derr != nil || d != p.Event.DetailDigest {
				return changed, fmt.Errorf("%w: pending issuer rotation does not match the active predecessor key", ErrInvalid)
			}
			if rerr := delegationwriteahead.Remove(p.Path); rerr != nil {
				return changed, rerr
			}
			opts.warn(fmt.Sprintf("discarding pending issuer key_rotation %s: key mutation is absent", p.Event.EventID))
			changed = true
		default:
			if oldFP == "" {
				return changed, fmt.Errorf("%w: pending issuer rotation is missing a verified retired predecessor matching the recorded rotation", ErrInvalid)
			}
			return changed, &IncompleteError{Reason: p.Event.Reason, Detail: "issuer key replacement was interrupted between retiring the old key and installing the successor"}
		}
	}
	return changed, nil
}
