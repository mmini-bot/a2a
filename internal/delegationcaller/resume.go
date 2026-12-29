package delegationcaller

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"sort"

	"github.com/mmini-bot/a2a/internal/delegationfirstprofile"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/secretfile"
)

// ResumeOptions configures P4/P5 continuation of pending activation records.
type ResumeOptions struct {
	DataDir         string
	NodeID          string
	NodeKey         ed25519.PrivateKey
	PolicyPublicKey ed25519.PublicKey
	Pending         []delegationwriteahead.Pending
	Warn            func(string)
}

// ResumePendingActivation completes or resolves activation pending records.
// It returns whether any pending activation record was resolved.
func ResumePendingActivation(opts ResumeOptions) (bool, error) {
	if opts.DataDir == "" || len(opts.NodeKey) != ed25519.PrivateKeySize || len(opts.PolicyPublicKey) != ed25519.PublicKeySize {
		return false, fmt.Errorf("%w: resume requires data dir, node key and policy key", ErrInvalid)
	}
	all := opts.Pending
	if all == nil {
		var err error
		all, err = delegationwriteahead.ReadAll(opts.DataDir, opts.NodeKey)
		if err != nil {
			return false, err
		}
	}
	groups := map[string][]delegationwriteahead.Pending{}
	for i := range all {
		loc := all[i].Record.Locator
		if loc.Type != delegationwriteahead.LocatorActivation {
			continue
		}
		groups[loc.Fingerprint] = append(groups[loc.Fingerprint], all[i])
	}
	if len(groups) == 0 {
		return false, nil
	}
	fps := make([]string, 0, len(groups))
	for fp := range groups {
		fps = append(fps, fp)
	}
	sort.Strings(fps)
	changed := false
	for _, fp := range fps {
		pending := groups[fp]
		skip := false
		for _, ev := range pendingEvents(pending) {
			if ev.Event != nil && ev.Event.Kind == "caller_removal" {
				skip = true
			}
			if ev.Event != nil && ev.Event.Kind == "key_rotation" && ev.Event.SubjectAgent == "" {
				skip = true
			}
		}
		if skip {
			continue
		}
		state, err := collectActivationPending(pending)
		if err != nil {
			return changed, err
		}
		callerPending := state.caller
		recordPath := ActivationRecordPath(opts.DataDir, fp)
		var record *ActivationRecord
		recordExists := false
		callerKey := ""
		if raw, rerr := os.ReadFile(recordPath); rerr == nil {
			rec, recApproval, _, verr := VerifyActivationRecord(raw, opts.NodeKey, opts.PolicyPublicKey)
			if verr != nil {
				return changed, verr
			}
			record = rec
			recordExists = true
			callerKey = recApproval.CallerKey
		} else if !os.IsNotExist(rerr) {
			return changed, rerr
		}
		if !recordExists {
			if callerPending == nil || state.callerLoc.ApprovalBytes == "" {
				kind := "activation"
				if events := pendingEvents(pending); len(events) > 0 && events[0].Event != nil {
					kind = events[0].Event.Kind
				}
				for i := range pending {
					if pending[i].Path != "" {
						if err := delegationwriteahead.Remove(pending[i].Path); err != nil {
							return changed, err
						}
					}
				}
				if opts.Warn != nil {
					opts.Warn(fmt.Sprintf("discarding pending %s record for caller %s: activation mutation is absent", kind, fp))
				}
				changed = true
				continue
			}
			loc := state.callerLoc
			approvalRaw, derr := base64.StdEncoding.Strict().DecodeString(loc.ApprovalBytes)
			if derr != nil {
				return changed, fmt.Errorf("%w: pending activation approval bytes", ErrInvalid)
			}
			approval, verr := delegationfirstprofile.VerifyApproval(approvalRaw, opts.PolicyPublicKey)
			if verr != nil {
				return changed, verr
			}
			callerKey = approval.CallerKey
			approvalDigest, derr := delegationfirstprofile.ApprovalDigest(approval)
			if derr != nil {
				return changed, derr
			}
			policySeq := loc.PolicySeq
			if policySeq == 0 {
				p, perr := LoadInstalledPolicy(opts.DataDir, opts.NodeID, opts.NodeKey, opts.PolicyPublicKey)
				if perr != nil {
					return changed, fmt.Errorf("%w: activation resume requires the installed policy: %v", ErrInvalid, perr)
				}
				policySeq = uint64(p.Seq)
			}
			body := ActivationBody{
				Agent: approval.Agent, CallerFingerprint: fp, RuleID: approval.RuleID,
				ScopeDigest: approval.ScopeDigest, ApprovalDigest: approvalDigest,
				RequestDigest: approval.RequestDigest, PolicySeq: int64(policySeq),
			}
			detail, derr := bodyDetailDigest(body)
			if derr != nil {
				return changed, derr
			}
			if callerPending.Event.DetailDigest != detail {
				return changed, fmt.Errorf("%w: pending caller_registration event does not match the located approval", ErrInvalid)
			}
			canonicalApproval, merr := jcs.Marshal(approval)
			if merr != nil {
				return changed, merr
			}
			if err := ensureRotationCoverage(opts.DataDir, approval.Agent, fp, state.rotation != nil); err != nil {
				return changed, err
			}
			// Before writing the activation record or appending any event,
			// require the replacement staged key to exist and match the
			// approved caller key, exactly as CLI activation does.
			if _, _, kerr := checkActivationKeyReplacement(opts.DataDir, body.Agent, fp, callerKey, false); kerr != nil {
				return changed, fmt.Errorf("%w: staged caller key replacement for caller %s unavailable: %v", ErrAdminOperationIncomplete, fp, kerr)
			}
			rec := &ActivationRecord{
				Agent: body.Agent, CallerFingerprint: body.CallerFingerprint, RuleID: body.RuleID,
				ScopeDigest: body.ScopeDigest, ApprovalDigest: body.ApprovalDigest,
				RequestDigest: body.RequestDigest, PolicySeq: body.PolicySeq,
				ApprovalBytes: base64.StdEncoding.EncodeToString(canonicalApproval),
				EventID:       callerPending.Event.EventID, EventDigest: callerPending.Digest,
			}
			raw, werr := signActivationRecord(rec, opts.NodeKey)
			if werr != nil {
				return changed, werr
			}
			if werr := writeRawActivationRecord(opts.DataDir, fp, raw); werr != nil {
				return changed, werr
			}
			verified, _, _, verr := VerifyActivationRecord(raw, opts.NodeKey, opts.PolicyPublicKey)
			if verr != nil {
				return changed, verr
			}
			record = verified
			recordExists = true
		}
		if recordExists && callerPending != nil {
			if callerPending.Event.EventID != record.EventID || callerPending.Digest != record.EventDigest {
				return changed, fmt.Errorf("%w: pending caller_registration event does not match activation record", ErrInvalid)
			}
			detail, derr := record.detailDigest()
			if derr != nil || callerPending.Event.DetailDigest != detail {
				return changed, fmt.Errorf("%w: pending caller_registration detail digest does not match activation record", ErrInvalid)
			}
		}
		if err := ensureRotationCoverage(opts.DataDir, record.Agent, fp, state.rotation != nil); err != nil {
			return changed, err
		}
		// Ordering note: every recorded event is appended before any key is
		// retired or activated (matching activation.go step 3). This protects
		// the old active key when the audit append fails, while allowing audit
		// events to exist for an unfinished rotation. Recovery is idempotent
		// from the pending record: existing events are matched by digest, and
		// keys move only after this replacement check succeeds. When the
		// approved caller key is not already active, an absent or invalid
		// .next key refuses admin_operation_incomplete without mutating the
		// active key, request or pending record. When the approved key is
		// already active, an unrelated staged .next is neither validated nor
		// touched; moveActivationKeys still reconciles a matching orphaned
		// .next.pub left by a crash before public-key cleanup.
		if _, _, kerr := checkActivationKeyReplacement(opts.DataDir, record.Agent, fp, callerKey, false); kerr != nil {
			return changed, fmt.Errorf("%w: staged caller key replacement for caller %s unavailable: %v", ErrAdminOperationIncomplete, fp, kerr)
		}
		if len(pending) > 0 {
			if err := appendActivationEvents(opts.DataDir, opts.NodeID, opts.NodeKey, pending); err != nil {
				return changed, err
			}
		}
		if _, merr := moveActivationKeys(opts.DataDir, record.Agent, fp); merr != nil {
			return changed, fmt.Errorf("activation_key_move_failed: run `a2a protected caller activate --approval <approval> --repair`: %v", merr)
		}
		if err := removePublishedRequest(opts.DataDir, record.RequestDigest); err != nil {
			return changed, err
		}
		for i := range pending {
			if pending[i].Path == "" {
				continue
			}
			if err := delegationwriteahead.Remove(pending[i].Path); err != nil {
				return changed, err
			}
		}
		changed = true
	}
	return changed, nil
}

func writeRawActivationRecord(dataDir, fp string, raw []byte) error {
	if err := os.MkdirAll(ActivationDir(dataDir), 0o700); err != nil {
		return err
	}
	if _, err := secretfile.Write(ActivationRecordPath(dataDir, fp), raw, 0o600, secretfile.Key); err != nil {
		return err
	}
	_, err := fsutil.SyncDir(ActivationDir(dataDir))
	return err
}
