package delegationrecovery

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationissuance"
	"github.com/mmini-bot/a2a/internal/delegationissuer"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
)

func provisioningStoreOptions(opts *Options, st *state) delegationprovisioning.StoreOptions {
	return delegationprovisioning.StoreOptions{
		DataDir: opts.DataDir, NodeID: opts.NodeID, NodeKey: opts.NodeKey,
		PolicyPublicKey: opts.PolicyPublicKey, PolicyDigest: st.manifest.Begin().PolicyDigest,
		Profile:      st.manifest.Begin().Profile,
		StatusRuleID: opts.StatusRuleID, IssuerRuleID: opts.IssuerRuleID,
	}
}

func adminOperationIncomplete(command, format string, args ...any) error {
	return fmt.Errorf("%w: %s: %s", ErrAdminOperationIncomplete, command, fmt.Sprintf(format, args...))
}

func withAdminStream(opts *Options, fn func(*delegationadminaudit.Stream) error) error {
	dir, cp := storePaths(opts.DataDir, labelAdminAudit)
	s, err := delegationadminaudit.Open(dir, cp, opts.NodeKey)
	if err != nil {
		return fmt.Errorf("%w: %w: admin audit open: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	fnErr := fn(s)
	closeErr := s.Close()
	if fnErr != nil {
		return fnErr
	}
	if closeErr != nil {
		return fmt.Errorf("%w: admin audit close: %w", delegationprovisioning.ErrStorageIntegrityFailure, closeErr)
	}
	return nil
}

func adminEventPresent(opts *Options, eventID, digest string) (bool, bool, error) {
	dir, cp := storePaths(opts.DataDir, labelAdminAudit)
	records, err := delegationadminaudit.Inspect(dir, cp, opts.NodeKey)
	if err != nil {
		return false, false, fmt.Errorf("%w: %w: admin audit inspect: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	for _, rec := range records {
		if rec.Event.EventID != eventID {
			continue
		}
		d, err := rec.Event.Digest()
		if err != nil {
			return false, false, fmt.Errorf("%w: admin audit digest: %w", delegationprovisioning.ErrStorageIntegrityFailure, err)
		}
		return true, d == digest, nil
	}
	return false, false, nil
}

func resolvePolicyPending(opts *Options, st *state, p *delegationwriteahead.Pending) error {
	loc := p.Record.Locator
	dir, cp := storePaths(opts.DataDir, labelPolicy)
	insp, err := delegationpolicy.Inspect(dir, cp, opts.NodeKey, opts.PolicyPublicKey)
	if err != nil {
		return fmt.Errorf("%w: %w: policy store inspect: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	present := false
	if insp.Seq >= int64(loc.PolicySeq) {
		target, err := delegationpolicy.InspectPolicyAt(dir, cp, opts.NodeKey, opts.PolicyPublicKey, int64(loc.PolicySeq))
		if err != nil {
			return fmt.Errorf("%w: %w: policy store target: %w", delegationprovisioning.ErrInconsistent,
				delegationprovisioning.ErrStorageIntegrityFailure, err)
		}
		if target != nil {
			d, derr := target.Digest()
			if derr != nil {
				return fmt.Errorf("%w: policy target digest: %w", delegationprovisioning.ErrStorageIntegrityFailure, derr)
			}
			if d != loc.PolicyDigest {
				return fmt.Errorf("%w: pending policy record %s names digest %s but policy seq %d has %s",
					delegationprovisioning.ErrStorageIntegrityFailure, p.Record.EventID, loc.PolicyDigest, loc.PolicySeq, d)
			}
			present = true
		}
	}
	if !present {
		found, same, aerr := adminEventPresent(opts, p.Event.EventID, p.Digest)
		if aerr != nil {
			return aerr
		}
		if found {
			if same {
				command := "a2a protected init"
				if loc.PolicySeq != 1 {
					command = "a2a protected policy install"
				}
				return adminOperationIncomplete(command, "policy installation seq %d has an audit event but no installed document", loc.PolicySeq)
			}
			return withAdminStream(opts, func(s *delegationadminaudit.Stream) error {
				return appendRecordedEventToStream(s, opts, p.Event, p.Digest, "policy_pending_event_conflict")
			})
		}
		if loc.PolicySeq == 1 {
			return fmt.Errorf("%w: interrupted genesis policy installation; run `a2a protected init` to resume",
				delegationprovisioning.ErrProvisioningIncomplete)
		}
		if err := delegationwriteahead.Remove(p.Path); err != nil {
			return err
		}
		st.recordPendingResolved("policy_installation")
		st.warn(opts, "discarding pending policy installation %s: policy seq %d is absent", p.Record.EventID, loc.PolicySeq)
		return nil
	}
	if err := withAdminStream(opts, func(s *delegationadminaudit.Stream) error {
		return appendRecordedEventToStream(s, opts, p.Event, p.Digest, "policy_pending_event_conflict")
	}); err != nil {
		return err
	}
	if faultAfterPendingEventAppend != nil {
		if ferr := faultAfterPendingEventAppend("policy_installation", p.Event); ferr != nil {
			return ferr
		}
	}
	if faultBeforePendingEventRemoval != nil {
		if ferr := faultBeforePendingEventRemoval("policy_installation", p.Event); ferr != nil {
			return ferr
		}
	}
	if err := delegationwriteahead.Remove(p.Path); err != nil {
		return err
	}
	st.recordPendingResolved("policy_installation")
	return nil
}

func appendIntegrityFailureBytes(s *delegationadminaudit.Stream, ev *delegationadminaudit.Event) error {
	digest, err := ev.Digest()
	if err != nil {
		return err
	}
	existing, found, err := s.LookupDigest(ev.EventID)
	if err != nil {
		return err
	}
	if found {
		if existing == digest {
			return nil
		}
		return fmt.Errorf("%w: %w: integrity_failure event conflict", delegationprovisioning.ErrStorageIntegrityFailure, delegationadminaudit.ErrConflict)
	}
	if _, err := s.Append(*ev); err != nil {
		return fmt.Errorf("%w: append integrity_failure: %w", delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	return nil
}

// pendingIssuanceAuditAbsent refuses to discard a pending issuance record
// when the admin audit stream already contains evidence for it: an event with
// the pending event id of any kind whose canonical digest differs (or matches
// while issuance is absent), or a credential_issuance event for the same
// credential id.
func pendingIssuanceAuditAbsent(opts *Options, p *delegationwriteahead.Pending) error {
	dir, cp := storePaths(opts.DataDir, labelAdminAudit)
	records, err := delegationadminaudit.Inspect(dir, cp, opts.NodeKey)
	if err != nil {
		return fmt.Errorf("%w: %w: pending issuance admin audit inspect: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	for i := range records {
		ev := &records[i].Event
		sameID := ev.EventID == p.Record.EventID
		sameCredential := ev.Kind == "credential_issuance" && ev.CredentialID == p.Event.CredentialID
		if !sameID && !sameCredential {
			continue
		}
		if sameID && !sameCredential {
			d, derr := ev.Digest()
			if derr != nil {
				return fmt.Errorf("%w: pending issuance audit digest: %w", delegationprovisioning.ErrStorageIntegrityFailure, derr)
			}
			if d == p.Digest {
				return fmt.Errorf("%w: %w: pending credential_issuance %s already recorded", delegationprovisioning.ErrInconsistent,
					delegationprovisioning.ErrStorageIntegrityFailure, p.Record.EventID)
			}
		}
		return fmt.Errorf("%w: %w: pending credential_issuance %s conflicts with recorded %s event %s", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, p.Record.EventID, ev.Kind, ev.EventID)
	}
	return nil
}

func resolveIssuancePending(opts *Options, st *state, p *delegationwriteahead.Pending) error {
	if !st.recoverySet[labelStatus] || !st.recoverySet[labelIssuance] {
		return fmt.Errorf("%w: issuance locator requires both status and issuance stores in the recovery set",
			delegationprovisioning.ErrStorageIntegrityFailure)
	}
	reqID := p.Record.Locator.RequestID
	issDir, issCP := storePaths(opts.DataDir, labelIssuance)
	iss, err := delegationissuance.OpenStore(issDir, issCP, opts.NodeKey)
	if err != nil {
		return fmt.Errorf("%w: %w: issuance store lookup: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	rec, lookupErr := iss.LookupIssuance(reqID)
	closeErr := iss.Close()
	if lookupErr != nil {
		return fmt.Errorf("%w: issuance lookup %s: %w", delegationprovisioning.ErrStorageIntegrityFailure, reqID, lookupErr)
	}
	if closeErr != nil {
		return fmt.Errorf("%w: issuance store close: %w", delegationprovisioning.ErrStorageIntegrityFailure, closeErr)
	}
	if rec == nil {
		if err := pendingIssuanceAuditAbsent(opts, p); err != nil {
			return err
		}
		if err := delegationwriteahead.Remove(p.Path); err != nil {
			return err
		}
		st.recordPendingResolved("issuance")
		st.warn(opts, "discarding pending credential_issuance %s: issuance for request %s is absent", p.Record.EventID, reqID)
		return nil
	}
	registered := false
	cfg, err := statusConfigForRecovery(opts)
	if err != nil {
		return err
	}
	statusDir, statusCP := storePaths(opts.DataDir, labelStatus)
	statusStore, err := delegationstatus.OpenStore(statusDir, statusCP, opts.NodeKey, cfg)
	if err != nil {
		return fmt.Errorf("%w: %w: status store lookup: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	credRaw, statusDigest, credErr := statusStore.CredentialByRequestID(reqID)
	statusCloseErr := statusStore.Close()
	if statusCloseErr != nil {
		return fmt.Errorf("%w: status store close: %w", delegationprovisioning.ErrStorageIntegrityFailure, statusCloseErr)
	}
	if credErr == nil {
		cred, perr := credential.ParseV2(credRaw)
		if perr != nil {
			return fmt.Errorf("%w: %w: registered credential for request %s is invalid: %v",
				delegationprovisioning.ErrInconsistent, delegationprovisioning.ErrStorageIntegrityFailure, reqID, perr)
		}
		if cred.ID != p.Event.CredentialID || statusDigest != p.Event.DetailDigest {
			return fmt.Errorf("%w: %w: registered credential %s (%s) for request %s does not match pending credential_issuance %s (%s)",
				delegationprovisioning.ErrInconsistent, delegationprovisioning.ErrStorageIntegrityFailure,
				cred.ID, statusDigest, reqID, p.Event.CredentialID, p.Event.DetailDigest)
		}
		registered = true
	} else if !errors.Is(credErr, delegationstatus.ErrUnknown) {
		return fmt.Errorf("%w: %w: status credential lookup %s: %w",
			delegationprovisioning.ErrInconsistent, delegationprovisioning.ErrStorageIntegrityFailure, reqID, credErr)
	}
	err = withAdminStream(opts, func(s *delegationadminaudit.Stream) error {
		if err := appendRecordedEventToStream(s, opts, p.Event, p.Digest, "issuance_pending_event_conflict"); err != nil {
			return err
		}
		if registered {
			return nil
		}
		actorKID := identity.Fingerprint(opts.NodeKey.Public().(ed25519.PublicKey))
		detail := p.Event.DetailDigest
		if detail == "" {
			detail = p.Digest
		}
		ev, err := delegationadminaudit.NewIntegrityFailureEvent(opts.NodeID, actorKID, "protected-delegation",
			"committed_unregistered", detail, p.Event.EventTime, "committed_unregistered\n"+p.Event.EventID)
		if err != nil {
			return err
		}
		return appendIntegrityFailureBytes(s, ev)
	})
	if err != nil {
		return err
	}
	if faultAfterPendingEventAppend != nil {
		if ferr := faultAfterPendingEventAppend("issuance", p.Event); ferr != nil {
			return ferr
		}
	}
	if faultBeforePendingEventRemoval != nil {
		if ferr := faultBeforePendingEventRemoval("issuance", p.Event); ferr != nil {
			return ferr
		}
	}
	if err := delegationwriteahead.Remove(p.Path); err != nil {
		return err
	}
	st.recordPendingResolved("issuance")
	return nil
}

func resolveProtectionPending(opts *Options, st *state, p *delegationwriteahead.Pending) error {
	dir, cp := storePaths(opts.DataDir, labelProtection)
	insp, err := delegationprotection.InspectRecovery(dir, cp, opts.NodeKey)
	if err != nil {
		return fmt.Errorf("%w: %w: protection store inspect: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	loc := p.Record.Locator
	committed, cerr := delegationprotection.PendingProtectionCommitted(insp, loc.ProtectionRevision, loc.ProtectionDigest)
	if cerr != nil {
		return fmt.Errorf("%w: %w: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, cerr)
	}
	if !committed {
		if err := delegationwriteahead.Remove(p.Path); err != nil {
			return err
		}
		st.recordPendingResolved("protection_apply")
		st.warn(opts, "discarding pending protection_apply %s: protection revision %d is absent", p.Record.EventID, loc.ProtectionRevision)
		return nil
	}
	if len(p.Events) == 0 {
		return fmt.Errorf("%w: %w: pending protection record %s carries no events",
			delegationprovisioning.ErrInconsistent, delegationprovisioning.ErrStorageIntegrityFailure, p.Record.EventID)
	}
	if err := withAdminStream(opts, func(s *delegationadminaudit.Stream) error {
		for i := range p.Events {
			pe := &p.Events[i]
			if pe.Event == nil {
				return fmt.Errorf("%w: pending protection event is nil", delegationprovisioning.ErrStorageIntegrityFailure)
			}
			if err := appendRecordedEventToStream(s, opts, pe.Event, pe.Digest, "protection_pending_event_conflict"); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if faultAfterPendingEventAppend != nil {
		if ferr := faultAfterPendingEventAppend("protection_apply", p.Event); ferr != nil {
			return ferr
		}
	}
	if faultBeforePendingEventRemoval != nil {
		if ferr := faultBeforePendingEventRemoval("protection_apply", p.Event); ferr != nil {
			return ferr
		}
	}
	if err := delegationwriteahead.Remove(p.Path); err != nil {
		return err
	}
	st.recordPendingResolved("protection_apply")
	return nil
}

func resolveStatusPending(opts *Options, st *state, p *delegationwriteahead.Pending) error {
	if !st.recoverySet[labelStatus] {
		return fmt.Errorf("%w: status locator requires the status store in the recovery set",
			delegationprovisioning.ErrStorageIntegrityFailure)
	}
	dir, cp := storePaths(opts.DataDir, labelStatus)
	insp, err := delegationstatus.InspectRecovery(dir, cp, opts.NodeKey)
	if err != nil {
		return fmt.Errorf("%w: %w: status store inspect: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	loc := p.Record.Locator
	present := false
	for _, d := range insp.PrefixDigests {
		if d == loc.EntryDigest {
			present = true
			break
		}
	}
	if !present {
		if err := delegationwriteahead.Remove(p.Path); err != nil {
			return err
		}
		st.recordPendingResolved("status")
		st.warn(opts, "discarding pending %s %s: status entry %s is absent",
			p.Event.Kind, p.Record.EventID, loc.EntryDigest)
		return nil
	}
	if err := withAdminStream(opts, func(s *delegationadminaudit.Stream) error {
		return appendRecordedEventToStream(s, opts, p.Event, p.Digest, "status_pending_event_conflict")
	}); err != nil {
		return err
	}
	if faultAfterPendingEventAppend != nil {
		if ferr := faultAfterPendingEventAppend("status", p.Event); ferr != nil {
			return ferr
		}
	}
	if faultBeforePendingEventRemoval != nil {
		if ferr := faultBeforePendingEventRemoval("status", p.Event); ferr != nil {
			return ferr
		}
	}
	if err := delegationwriteahead.Remove(p.Path); err != nil {
		return err
	}
	st.recordPendingResolved("status")
	return nil
}

func p4(opts *Options, st *state) error {
	if faultBeforeP4 != nil {
		if err := faultBeforeP4(); err != nil {
			return err
		}
	}
	storeOpts := provisioningStoreOptions(opts, st)
	changed, err := delegationprovisioning.ResolvePendingLifecycleAudit(st.manifest, storeOpts)
	if err != nil {
		return err
	}
	if changed {
		st.recordPendingResolved("lifecycle_transition")
	}
	all, err := delegationwriteahead.ReadAll(opts.DataDir, opts.NodeKey)
	if err != nil {
		return fmt.Errorf("%w: %w: pending records: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	if changed, ierr := delegationissuer.ResolvePending(delegationissuer.ResolveOptions{
		DataDir: opts.DataDir, NodeID: opts.NodeID, NodeKey: opts.NodeKey,
		Warn: func(w string) { st.warn(opts, "%s", w) },
	}); ierr != nil {
		var inc *delegationissuer.IncompleteError
		if errors.As(ierr, &inc) {
			return adminOperationIncomplete("a2a protected issuer activate --reason "+inc.Reason, "%v", ierr)
		}
		return ierr
	} else if changed {
		st.recordPendingResolved("activation")
	}
	if changed, aerr := delegationcaller.ResumePendingActivation(delegationcaller.ResumeOptions{
		DataDir: opts.DataDir, NodeID: opts.NodeID, NodeKey: opts.NodeKey,
		PolicyPublicKey: opts.PolicyPublicKey, Pending: all,
		Warn: func(w string) { st.warn(opts, "%s", w) },
	}); aerr != nil {
		if errors.Is(aerr, delegationcaller.ErrAdminOperationIncomplete) {
			return adminOperationIncomplete("a2a protected caller activate --approval <approval> --reason <reason>", "%v", aerr)
		}
		return aerr
	} else if changed {
		st.recordPendingResolved("activation")
	}
	if remaining, rerr := delegationwriteahead.ReadAll(opts.DataDir, opts.NodeKey); rerr != nil {
		return fmt.Errorf("%w: %w: pending records: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, rerr)
	} else {
		for i := range remaining {
			if remaining[i].Record.Locator.Type == delegationwriteahead.LocatorActivation {
				return fmt.Errorf("%w: unresolved activation pending record %s remains after activation recovery",
					ErrUnsupportedLocator, remaining[i].Record.EventID)
			}
		}
	}
	for i := range all {
		p := &all[i]
		switch p.Record.Locator.Type {
		case delegationwriteahead.LocatorPolicy:
			if err := resolvePolicyPending(opts, st, p); err != nil {
				return err
			}
		case delegationwriteahead.LocatorIssuance:
			if err := resolveIssuancePending(opts, st, p); err != nil {
				return err
			}
		case delegationwriteahead.LocatorStatus:
			if err := resolveStatusPending(opts, st, p); err != nil {
				return err
			}
		case delegationwriteahead.LocatorProtection:
			if err := resolveProtectionPending(opts, st, p); err != nil {
				return err
			}
		case delegationwriteahead.LocatorRecovery:
			return fmt.Errorf("%w: unresolved storage_recovery pending record %s remains after P3",
				delegationprovisioning.ErrStorageIntegrityFailure, p.Record.EventID)
		case delegationwriteahead.LocatorLifecycle:
			return fmt.Errorf("%w: unresolved lifecycle pending record %s remains after lifecycle reconciliation",
				delegationprovisioning.ErrStorageIntegrityFailure, p.Record.EventID)
		case delegationwriteahead.LocatorActivation:
			// Resolved as a group above.
			continue
		default:
			return fmt.Errorf("%w: unsupported pending locator type %q",
				delegationprovisioning.ErrStorageIntegrityFailure, p.Record.Locator.Type)
		}
	}
	return nil
}
