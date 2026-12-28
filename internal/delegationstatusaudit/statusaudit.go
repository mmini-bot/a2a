// Package delegationstatusaudit applies status mutations under the
// write-ahead protocol of Stage 4.1 design section 5.1.
package delegationstatusaudit

import (
	"crypto/ed25519"
	"fmt"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
)

// Build constructs the audit event and its typed mutation locator, and returns
// the idempotent mutation function. It runs only after the audit reader has
// been verified.
type Build func() (*delegationadminaudit.Event, delegationwriteahead.Locator, func() error, error)

// Hooks are optional fault-injection seams for tests. Nothing in production
// installs them.
type Hooks struct {
	AfterPendingWrite    func(*delegationadminaudit.Event) error
	AfterApply           func(*delegationadminaudit.Event) error
	AfterEventAppend     func(*delegationadminaudit.Event) error
	BeforePendingRemoval func(*delegationadminaudit.Event) error
	ConflictPrefix       string
}

var (
	faultAfterPendingWrite    func(*delegationadminaudit.Event) error
	faultAfterApply           func(*delegationadminaudit.Event) error
	faultBeforePendingRemoval func(*delegationadminaudit.Event) error
)

// InjectFaults installs status audit fault seams and returns a restore func.
func InjectFaults(afterPending, afterApply, beforeRemoval func(*delegationadminaudit.Event) error) func() {
	pa, aa, br := faultAfterPendingWrite, faultAfterApply, faultBeforePendingRemoval
	faultAfterPendingWrite, faultAfterApply, faultBeforePendingRemoval = afterPending, afterApply, beforeRemoval
	return func() {
		faultAfterPendingWrite, faultAfterApply, faultBeforePendingRemoval = pa, aa, br
	}
}

func appendIntegrityFailure(s *delegationadminaudit.Stream, nodeID, actorKID, reason, detail, eventTime, seed string) error {
	ev, err := delegationadminaudit.NewIntegrityFailureEvent(nodeID, actorKID, "protected-delegation", reason, detail, eventTime, seed)
	if err != nil {
		return err
	}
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
		return fmt.Errorf("%w: integrity_failure event conflict", delegationadminaudit.ErrConflict)
	}
	_, err = s.Append(*ev)
	return err
}

// AppendEventWithActor is AppendEvent with the node actor key identifier used
// for the integrity_failure event.
func AppendEventWithActor(s *delegationadminaudit.Stream, nodeID, actorKID string, ev *delegationadminaudit.Event, expectedDigest, conflictPrefix string) error {
	if s == nil || ev == nil {
		return delegationadminaudit.ErrInvalid
	}
	if conflictPrefix == "" {
		conflictPrefix = "status_pending_event_conflict"
	}
	existing, found, err := s.LookupDigest(ev.EventID)
	if err != nil {
		return err
	}
	if found {
		if existing == expectedDigest {
			return nil
		}
		conflictErr := fmt.Errorf("%w: status audit event %s conflicts with recorded bytes", delegationadminaudit.ErrConflict, ev.EventID)
		seed := conflictPrefix + "\n" + ev.EventID + "\n" + existing + "\n" + expectedDigest
		if ferr := appendIntegrityFailure(s, nodeID, actorKID, "audit_conflict", expectedDigest, ev.EventTime, seed); ferr != nil {
			return fmt.Errorf("%w: %v", conflictErr, ferr)
		}
		return conflictErr
	}
	_, err = s.Append(*ev)
	return err
}

// AppendIntegrityFailureBytes appends ev unless it already exists with the
// same digest, returning ErrConflict when the recorded bytes differ.
func AppendIntegrityFailureBytes(s *delegationadminaudit.Stream, ev *delegationadminaudit.Event) error {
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
		return fmt.Errorf("%w: integrity_failure event conflict", delegationadminaudit.ErrConflict)
	}
	_, err = s.Append(*ev)
	return err
}

// Execute runs one administrative status mutation under section 5.1:
// verify the audit reader, build the event, write and sync the pending record,
// apply the idempotent mutation, append the event unless its id exists, and
// remove the pending record.
func Execute(dataDir, nodeID string, nodeKey ed25519.PrivateKey, build Build, hooks Hooks) error {
	if len(nodeKey) != ed25519.PrivateKeySize {
		return delegationadminaudit.ErrInvalid
	}
	actorKID := identity.Fingerprint(nodeKey.Public().(ed25519.PublicKey))
	dir := filepath.Join(dataDir, "state", "delegation-admin-audit")
	cp := filepath.Join(dataDir, "protected", "delegation-admin-audit.head")
	s, err := delegationadminaudit.OpenNoRecovery(dir, cp, nodeKey)
	if err != nil {
		return err
	}
	if _, _, err := s.Head(); err != nil {
		_ = s.Close()
		return err
	}
	if err := s.Close(); err != nil {
		return err
	}
	ev, loc, apply, err := build()
	if err != nil {
		return err
	}
	if ev == nil || apply == nil {
		return delegationadminaudit.ErrInvalid
	}
	raw, err := ev.Canonical()
	if err != nil {
		return err
	}
	digest, err := ev.Digest()
	if err != nil {
		return err
	}
	rec, recRaw, err := delegationwriteahead.NewRecord(raw, loc, nodeKey)
	if err != nil {
		return err
	}
	if err := delegationwriteahead.Write(dataDir, rec.EventID, recRaw); err != nil {
		return err
	}
	if hooks.AfterPendingWrite != nil {
		if err := hooks.AfterPendingWrite(ev); err != nil {
			return err
		}
	}
	if faultAfterPendingWrite != nil {
		if err := faultAfterPendingWrite(ev); err != nil {
			return err
		}
	}
	if err := apply(); err != nil {
		return err
	}
	if hooks.AfterApply != nil {
		if err := hooks.AfterApply(ev); err != nil {
			return err
		}
	}
	if faultAfterApply != nil {
		if err := faultAfterApply(ev); err != nil {
			return err
		}
	}
	prefix := hooks.ConflictPrefix
	if prefix == "" {
		prefix = "status_pending_event_conflict"
	}
	s, err = delegationadminaudit.OpenNoRecovery(dir, cp, nodeKey)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			_ = s.Close()
		}
	}()
	if err := AppendEventWithActor(s, nodeID, actorKID, ev, digest, prefix); err != nil {
		return err
	}
	if hooks.AfterEventAppend != nil {
		if err := hooks.AfterEventAppend(ev); err != nil {
			return err
		}
	}
	if hooks.BeforePendingRemoval != nil {
		if err := hooks.BeforePendingRemoval(ev); err != nil {
			return err
		}
	}
	if faultBeforePendingRemoval != nil {
		if err := faultBeforePendingRemoval(ev); err != nil {
			return err
		}
	}
	if err := delegationwriteahead.Remove(delegationwriteahead.Path(dataDir, rec.EventID)); err != nil {
		return err
	}
	closed = true
	return s.Close()
}
