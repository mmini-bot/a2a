package delegationpolicy

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
)

// ErrPredecessorUnaudited refuses an installation or startup when an installed
// policy sequence has no matching policy_installation audit event.
var ErrPredecessorUnaudited = fmt.Errorf("%w: predecessor_unaudited", ErrInvalid)

// Fault-injection seams for tests. They simulate process crashes at each
// durable boundary of InstallAudited.
var (
	faultAfterInstallPendingWrite   func(*Policy) error
	faultAfterDocumentWrite         func(*Policy) error
	faultAfterCheckpointPublication func(*Policy) error
	faultAfterPolicyEventAppend     func(*Policy) error
	faultBeforePolicyPendingRemoval func(*Policy) error
)

// SetNodeID binds the Store to the node identity used in administrative audit
// events. Store creation and opening do not take a node id argument, so the
// provisioning and recovery code sets it explicitly.
func (s *Store) SetNodeID(id string) {
	if s != nil && identity.ValidNodeID(id) {
		s.nodeID = id
	}
}

func (s *Store) dataDir() string {
	dir := filepath.Dir(s.checkpointPath)
	for p := dir; ; p = filepath.Dir(p) {
		if filepath.Base(p) == "protected" {
			return filepath.Dir(p)
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	return dir
}

func (s *Store) resolveNodeID(audit *delegationadminaudit.Stream) (string, error) {
	if s.nodeID != "" && identity.ValidNodeID(s.nodeID) {
		return s.nodeID, nil
	}
	dataDir := s.dataDir()
	if raw, err := os.ReadFile(filepath.Join(dataDir, "protected", "provisioning.json")); err == nil {
		var entries []struct {
			NodeID string `json:"node_id"`
			KeyID  string `json:"key_id"`
		}
		if json.Unmarshal(raw, &entries) == nil && len(entries) > 0 && identity.ValidNodeID(entries[0].NodeID) {
			return entries[0].NodeID, nil
		}
	}
	if raw, err := os.ReadFile(filepath.Join(dataDir, "config.json")); err == nil {
		var cfg struct {
			NodeID string `json:"node_id"`
		}
		if json.Unmarshal(raw, &cfg) == nil && identity.ValidNodeID(cfg.NodeID) {
			return cfg.NodeID, nil
		}
	}
	if audit != nil {
		if rec, ok, err := audit.Head(); err == nil && ok && identity.ValidNodeID(rec.Event.ReceiverNode) {
			return rec.Event.ReceiverNode, nil
		}
	}
	return "", fmt.Errorf("%w: cannot determine node id for policy installation audit", ErrInvalid)
}

func appendPolicyIntegrityFailure(audit *delegationadminaudit.Stream, nodeID, actorKID, reason, detail, eventTime, seed string) error {
	ev, err := delegationadminaudit.NewIntegrityFailureEvent(nodeID, actorKID, "protected-delegation", reason, detail, eventTime, seed)
	if err != nil {
		return err
	}
	raw, err := ev.Canonical()
	if err != nil {
		return err
	}
	digest, err := ev.Digest()
	if err != nil {
		return err
	}
	existing, found, lerr := audit.LookupDigest(ev.EventID)
	if lerr != nil {
		return lerr
	}
	if found {
		if existing == digest {
			return nil
		}
		return fmt.Errorf("%w: integrity_failure event conflict", delegationadminaudit.ErrConflict)
	}
	_, aerr := audit.Append(*ev)
	_ = raw
	return aerr
}

func (s *Store) readPendingPolicyRecord(dataDir string, p *Policy, digest, eventID string) (*delegationwriteahead.Pending, *delegationadminaudit.Event, []byte, string, error) {
	all, err := delegationwriteahead.ReadAll(dataDir, s.priv)
	if err != nil {
		return nil, nil, nil, "", err
	}
	var found *delegationwriteahead.Pending
	for i := range all {
		pr := &all[i]
		if pr.Record.Locator.Type != delegationwriteahead.LocatorPolicy {
			continue
		}
		if pr.Record.Locator.PolicySeq != uint64(p.Seq) {
			continue
		}
		if pr.Record.Locator.PolicyDigest != digest || pr.Record.EventID != eventID {
			return nil, nil, nil, "", fmt.Errorf("%w: pending policy record %s does not match policy seq %d",
				delegationwriteahead.ErrStorageIntegrityFailure, pr.Record.EventID, p.Seq)
		}
		if found != nil {
			return nil, nil, nil, "", fmt.Errorf("%w: duplicate pending policy records for seq %d",
				delegationwriteahead.ErrStorageIntegrityFailure, p.Seq)
		}
		cp := *pr
		found = &cp
	}
	if found != nil {
		return found, found.Event, found.Raw, found.Digest, nil
	}
	return nil, nil, nil, "", nil
}

func (s *Store) verifyPolicyChainAuditLocked(audit *delegationadminaudit.Stream, nodeID string, maxSeq int64) error {
	if maxSeq <= 0 {
		return nil
	}
	records, err := audit.Records()
	if err != nil {
		return err
	}
	bySeq := map[uint64][]delegationadminaudit.Event{}
	for _, rec := range records {
		if rec.Event.Kind != "policy_installation" {
			continue
		}
		bySeq[rec.Event.PolicySeq] = append(bySeq[rec.Event.PolicySeq], rec.Event)
	}
	actorKID := identity.Fingerprint(s.priv.Public().(ed25519.PublicKey))
	for seq := int64(1); seq <= maxSeq; seq++ {
		p, err := s.readPolicy(seq)
		if err != nil {
			return fmt.Errorf("%w: policy seq %d: %v", ErrPredecessorUnaudited, seq, err)
		}
		if p == nil {
			return fmt.Errorf("%w: policy seq %d is missing", ErrPredecessorUnaudited, seq)
		}
		digest, err := p.Digest()
		if err != nil {
			return fmt.Errorf("%w: policy seq %d digest: %v", ErrPredecessorUnaudited, seq, err)
		}
		events := bySeq[uint64(seq)]
		if len(events) == 0 {
			return fmt.Errorf("%w: policy seq %d has no policy_installation audit event", ErrPredecessorUnaudited, seq)
		}
		if len(events) != 1 {
			return fmt.Errorf("%w: policy seq %d has %d policy_installation audit events", ErrPredecessorUnaudited, seq, len(events))
		}
		ev := events[0]
		wantID, werr := delegationadminaudit.PolicyInstallationEventID(p.Domain, nodeID, uint64(seq), p.IssuedAt, digest)
		if werr != nil || ev.EventID != wantID || ev.EventTime != p.IssuedAt ||
			ev.ReceiverNode != nodeID || ev.ActorKID != actorKID || ev.Domain != p.Domain ||
			ev.DetailDigest != digest || ev.PolicySeq != uint64(seq) {
			return fmt.Errorf("%w: policy seq %d audit event does not match the installed policy", ErrPredecessorUnaudited, seq)
		}
	}
	return nil
}

// VerifyPolicyChainAudit verifies that every installed policy sequence has its
// exact policy_installation event in the administrative audit stream. It never
// mutates storage.
func (s *Store) VerifyPolicyChainAudit(audit *delegationadminaudit.Stream) error {
	if s == nil || audit == nil {
		return ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := lockStore(s.lockPath())
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.checkCheckpointLocation(false); err != nil {
		return err
	}
	cp, err := s.readCheckpoint()
	if err != nil {
		return err
	}
	if _, err := s.verifyChain(cp); err != nil {
		return err
	}
	if _, _, err := audit.Head(); err != nil {
		return err
	}
	nodeID, err := s.resolveNodeID(audit)
	if err != nil {
		return err
	}
	return s.verifyPolicyChainAuditLocked(audit, nodeID, cp.Seq)
}

// VerifyPolicyChainAudit is the package-level form of Store.VerifyPolicyChainAudit.
func VerifyPolicyChainAudit(s *Store, audit *delegationadminaudit.Stream) error {
	return s.VerifyPolicyChainAudit(audit)
}

// InstallAudited installs a signed policy and records its policy_installation
// audit event under the write-ahead protocol of design sections 5.1 and 5.3.
// The pending record is written before the policy document; the event bytes in
// an existing pending record are reused verbatim.
func (s *Store) InstallAudited(audit *delegationadminaudit.Stream, raw []byte, reason string) (*Policy, error) {
	return s.installAudited(audit, raw, reason, false)
}

// InstallGenesisAudited is InstallAudited for the first genesis installation
// from provisioning init. It alone may create the initial pending record when
// the genesis policy (seq 1) is already installed at the checkpoint without an
// audit event or pending record, as with an accepted unrecorded genesis.
func (s *Store) InstallGenesisAudited(audit *delegationadminaudit.Stream, raw []byte, reason string) (*Policy, error) {
	return s.installAudited(audit, raw, reason, true)
}

func (s *Store) installAudited(audit *delegationadminaudit.Stream, raw []byte, reason string, allowInitialGenesisPending bool) (*Policy, error) {
	if s == nil || audit == nil {
		return nil, ErrInvalid
	}
	if _, _, err := audit.Head(); err != nil {
		return nil, err
	}
	if !delegationadminaudit.ValidReason(reason) {
		return nil, fmt.Errorf("%w: reason must be a bounded administrative reason code", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := lockStore(s.lockPath())
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.checkCheckpointLocation(false); err != nil {
		return nil, err
	}
	cp, err := s.readCheckpoint()
	if err != nil {
		return nil, err
	}
	if cp.Seq < s.accepted.Seq {
		return nil, ErrStorageRollback
	}
	if cp != s.accepted {
		return nil, ErrCheckpoint
	}
	head, err := s.verifyChain(cp)
	if err != nil {
		return nil, err
	}
	p, err := Verify(raw, s.policyKey)
	if err != nil {
		return nil, err
	}
	digest, err := p.Digest()
	if err != nil {
		return nil, err
	}
	actorKID := identity.Fingerprint(s.priv.Public().(ed25519.PublicKey))
	nodeID, err := s.resolveNodeID(audit)
	if err != nil {
		return nil, err
	}
	eventID, err := delegationadminaudit.PolicyInstallationEventID(p.Domain, nodeID, uint64(p.Seq), p.IssuedAt, digest)
	if err != nil {
		return nil, err
	}
	evNew, err := delegationadminaudit.NewPolicyInstallationEvent(p.Domain, nodeID, actorKID, p.IssuedAt, uint64(p.Seq), digest, reason)
	if err != nil {
		return nil, err
	}
	rawNew, err := evNew.Canonical()
	if err != nil {
		return nil, err
	}
	digestNew, err := evNew.Digest()
	if err != nil {
		return nil, err
	}
	dataDir := s.dataDir()
	pend, pendEv, _, pendDigest, err := s.readPendingPolicyRecord(dataDir, p, digest, eventID)
	if err != nil {
		return nil, err
	}
	ev, evDigest := evNew, digestNew
	if pend != nil {
		if pendDigest != digestNew {
			conflictErr := fmt.Errorf("%w: pending policy event %s conflicts with requested reason", delegationadminaudit.ErrConflict, eventID)
			if ferr := appendPolicyIntegrityFailure(audit, nodeID, actorKID, "audit_conflict", digestNew, evNew.EventTime,
				"policy-pending-conflict\n"+eventID+"\n"+pendDigest+"\n"+digestNew); ferr != nil {
				return nil, errors.Join(conflictErr, ferr)
			}
			return nil, conflictErr
		}
		ev, evDigest = pendEv, pendDigest
	}
	existingDigest, found, err := audit.LookupDigest(ev.EventID)
	if err != nil {
		return nil, err
	}
	if found && existingDigest != evDigest {
		conflictErr := fmt.Errorf("%w: policy installation event %s conflicts with recorded bytes", delegationadminaudit.ErrConflict, ev.EventID)
		if ferr := appendPolicyIntegrityFailure(audit, nodeID, actorKID, "audit_conflict", evDigest, ev.EventTime,
			"policy-event-conflict\n"+ev.EventID+"\n"+existingDigest+"\n"+evDigest); ferr != nil {
			return nil, errors.Join(conflictErr, ferr)
		}
		return nil, conflictErr
	}

	installedAtCP := false
	docAhead := false
	var installed *Policy
	switch {
	case cp.Seq == p.Seq:
		if cp.Digest != digest {
			return nil, s.markFork(p.Seq, cp.Digest, digest)
		}
		if head != nil && head.Seq > cp.Seq && head.Seq != p.Seq {
			return nil, ErrCheckpoint
		}
		installedAtCP = true
		if head != nil && head.Seq == p.Seq {
			installed = head
		} else {
			installed, err = s.readPolicy(p.Seq)
			if err != nil {
				return nil, err
			}
			if installed == nil {
				return nil, ErrCheckpoint
			}
		}
	case cp.Seq > p.Seq:
		stored, rerr := s.readPolicy(p.Seq)
		if rerr != nil {
			return nil, rerr
		}
		if stored == nil {
			return nil, fmt.Errorf("%w: seq %d is missing from the chain", ErrInvalid, p.Seq)
		}
		storedDigest, derr := stored.Digest()
		if derr != nil {
			return nil, derr
		}
		if storedDigest != digest {
			return nil, s.markFork(p.Seq, storedDigest, digest)
		}
		return nil, fmt.Errorf("%w: seq %d is superseded by seq %d", ErrRollback, p.Seq, cp.Seq)
	case p.Seq > cp.Seq+1:
		return nil, fmt.Errorf("%w: seq %d is ahead of installed seq %d", ErrGap, p.Seq, cp.Seq)
	default:
		if head != nil && head.Seq > cp.Seq {
			if head.Seq != p.Seq {
				return nil, ErrCheckpoint
			}
			hd, derr := head.Digest()
			if derr != nil || hd != digest {
				return nil, ErrCheckpoint
			}
			docAhead = true
			installed = head
		}
	}

	maxSeq := cp.Seq
	if installedAtCP {
		maxSeq = p.Seq - 1
	}
	if err := s.verifyPolicyChainAuditLocked(audit, nodeID, maxSeq); err != nil {
		return nil, err
	}

	pendingPath := delegationwriteahead.Path(dataDir, ev.EventID)
	if pend != nil {
		pendingPath = pend.Path
	}
	pendingExists := pend != nil
	if installedAtCP && !found && !pendingExists {
		if !(allowInitialGenesisPending && p.Seq == 1) {
			return nil, fmt.Errorf("%w: policy seq %d is installed without its policy_installation audit event or pending record",
				delegationwriteahead.ErrStorageIntegrityFailure, p.Seq)
		}
	}
	if docAhead && !found && !pendingExists {
		if !(allowInitialGenesisPending && p.Seq == 1) {
			return nil, fmt.Errorf("%w: policy seq %d document is ahead of its checkpoint without its policy_installation audit event or pending record",
				delegationwriteahead.ErrStorageIntegrityFailure, p.Seq)
		}
	}
	ensurePending := func() error {
		if pendingExists {
			return nil
		}
		loc := delegationwriteahead.Locator{
			Type: delegationwriteahead.LocatorPolicy, Kind: "policy_installation",
			PolicySeq: uint64(p.Seq), PolicyDigest: digest,
		}
		_, recRaw, nerr := delegationwriteahead.NewRecord(rawNew, loc, s.priv)
		if nerr != nil {
			return nerr
		}
		if werr := delegationwriteahead.Write(dataDir, ev.EventID, recRaw); werr != nil {
			return werr
		}
		pendingPath = delegationwriteahead.Path(dataDir, ev.EventID)
		pendingExists = true
		if faultAfterInstallPendingWrite != nil {
			if ferr := faultAfterInstallPendingWrite(p); ferr != nil {
				return ferr
			}
		}
		return nil
	}

	if installedAtCP && found {
		if err := s.verifyPolicyChainAuditLocked(audit, nodeID, p.Seq); err != nil {
			return nil, err
		}
		if pendingExists {
			if faultBeforePolicyPendingRemoval != nil {
				if ferr := faultBeforePolicyPendingRemoval(p); ferr != nil {
					return nil, ferr
				}
			}
			if rerr := delegationwriteahead.Remove(pendingPath); rerr != nil {
				return nil, rerr
			}
		}
		return installed, nil
	}
	if found && !installedAtCP && !docAhead {
		return nil, fmt.Errorf("%w: policy event exists without installed policy", ErrCheckpoint)
	}

	if !installedAtCP && !docAhead {
		if err := ensurePending(); err != nil {
			return nil, err
		}
		if s.unsettled {
			if err := s.syncCheckpointDir(); err != nil {
				return nil, err
			}
			s.unsettled = false
		}
		installed, err = s.install(p, raw, head)
		if err != nil {
			return nil, err
		}
		if faultAfterDocumentWrite != nil {
			if ferr := faultAfterDocumentWrite(installed); ferr != nil {
				return nil, ferr
			}
		}
		if installed.Seq > cp.Seq {
			if err := s.advance(installed); err != nil {
				return nil, err
			}
			if faultAfterCheckpointPublication != nil {
				if ferr := faultAfterCheckpointPublication(installed); ferr != nil {
					return nil, ferr
				}
			}
		}
	} else if docAhead {
		if !found {
			if err := ensurePending(); err != nil {
				return nil, err
			}
		} else if err := s.verifyPolicyChainAuditLocked(audit, nodeID, cp.Seq); err != nil {
			return nil, err
		}
		if s.unsettled {
			if err := s.syncCheckpointDir(); err != nil {
				return nil, err
			}
			s.unsettled = false
		}
		if err := s.advance(installed); err != nil {
			return nil, err
		}
		if faultAfterCheckpointPublication != nil {
			if ferr := faultAfterCheckpointPublication(installed); ferr != nil {
				return nil, ferr
			}
		}
	} else { // installedAtCP, event missing
		if err := ensurePending(); err != nil {
			return nil, err
		}
	}

	if !found {
		if _, aerr := audit.Append(*ev); aerr != nil {
			return nil, aerr
		}
		if faultAfterPolicyEventAppend != nil {
			if ferr := faultAfterPolicyEventAppend(p); ferr != nil {
				return nil, ferr
			}
		}
	}
	if pendingExists {
		if faultBeforePolicyPendingRemoval != nil {
			if ferr := faultBeforePolicyPendingRemoval(p); ferr != nil {
				return nil, ferr
			}
		}
		if err := delegationwriteahead.Remove(pendingPath); err != nil {
			return nil, err
		}
	}
	return installed, nil
}

// InstallAuditedPackage is the package-level form of Store.InstallAudited.
func InstallAudited(s *Store, audit *delegationadminaudit.Stream, raw []byte, reason string) (*Policy, error) {
	return s.InstallAudited(audit, raw, reason)
}

// InstallFaultPoint names a durable boundary of InstallAudited for test fault
// injection.
type InstallFaultPoint string

const (
	InstallFaultAfterPendingWrite    InstallFaultPoint = "after_pending_write"
	InstallFaultAfterDocumentWrite   InstallFaultPoint = "after_document_write"
	InstallFaultAfterCheckpoint      InstallFaultPoint = "after_checkpoint_publication"
	InstallFaultAfterEventAppend     InstallFaultPoint = "after_event_append"
	InstallFaultBeforePendingRemoval InstallFaultPoint = "before_pending_removal"
)

// InjectInstallFault installs a fault seam at point and returns a function
// restoring the previous seam. Nothing in production calls it.
func InjectInstallFault(point InstallFaultPoint, fn func(*Policy) error) (restore func()) {
	var prev func(*Policy) error
	switch point {
	case InstallFaultAfterPendingWrite:
		prev = faultAfterInstallPendingWrite
		faultAfterInstallPendingWrite = fn
	case InstallFaultAfterDocumentWrite:
		prev = faultAfterDocumentWrite
		faultAfterDocumentWrite = fn
	case InstallFaultAfterCheckpoint:
		prev = faultAfterCheckpointPublication
		faultAfterCheckpointPublication = fn
	case InstallFaultAfterEventAppend:
		prev = faultAfterPolicyEventAppend
		faultAfterPolicyEventAppend = fn
	case InstallFaultBeforePendingRemoval:
		prev = faultBeforePolicyPendingRemoval
		faultBeforePolicyPendingRemoval = fn
	}
	return func() {
		switch point {
		case InstallFaultAfterPendingWrite:
			faultAfterInstallPendingWrite = prev
		case InstallFaultAfterDocumentWrite:
			faultAfterDocumentWrite = prev
		case InstallFaultAfterCheckpoint:
			faultAfterCheckpointPublication = prev
		case InstallFaultAfterEventAppend:
			faultAfterPolicyEventAppend = prev
		case InstallFaultBeforePendingRemoval:
			faultBeforePolicyPendingRemoval = prev
		}
	}
}
