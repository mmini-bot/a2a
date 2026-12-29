package delegationprovisioning

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/identity"
)

// Fault-injection seams for pending publication and audit append crashes.
var (
	faultAfterPendingWrite func(Entry) error
)

type lifecycleExtra struct {
	event *delegationadminaudit.Event
	raw   []byte
}

type lifecycleAppend struct {
	entryIndex    int
	event         *delegationadminaudit.Event
	raw           []byte
	extras        []lifecycleExtra
	pending       *pendingOnDisk
	policyInstall bool
	skipPrimary   bool
}

type lifecyclePlan struct {
	records             []delegationadminaudit.Record
	existing            int
	ahead               bool
	reconcileCheckpoint bool
	appends             []lifecycleAppend
	removePending       []*pendingOnDisk
}

func bootstrapLifecycleEntry(e Entry) bool {
	return e.Kind == KindBegin || (e.Kind == KindStoreCreated && e.Store == string(StoreAdminAudit))
}

func planLifecycleAudit(m *Manifest, opts StoreOptions) (*lifecyclePlan, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: missing manifest", ErrStorageIntegrityFailure)
	}
	dir, cp := storePaths(opts.DataDir, StoreAdminAudit)
	insp, err := delegationadminaudit.InspectAllowAhead(dir, cp, opts.NodeKey)
	if err != nil {
		return nil, fmt.Errorf("%w: admin audit: %w", ErrStorageIntegrityFailure, err)
	}
	plan := &lifecyclePlan{
		records:  insp.Records,
		ahead:    insp.Ahead,
		existing: 0,
	}
	recordRaw := make(map[string][]byte, len(insp.Records))
	for _, rec := range insp.Records {
		raw, cerr := rec.Event.Canonical()
		if cerr != nil {
			return nil, fmt.Errorf("%w: admin audit event %s: %v", ErrStorageIntegrityFailure, rec.Event.EventID, cerr)
		}
		recordRaw[rec.Event.EventID] = raw
	}

	pendingDisk, err := readPendingRecords(opts.DataDir, opts.NodeKey)
	if err != nil {
		return nil, err
	}
	pendingByID := make(map[string]*pendingOnDisk, len(pendingDisk))
	pendingRawByID := make(map[string][]byte, len(pendingDisk))
	pendingByEntry := make(map[int]*pendingOnDisk)
	for i := range pendingDisk {
		p := &pendingDisk[i]
		p.entryIndex = -1
		if len(p.events) == 0 {
			pendingByID[p.rec.EventID] = p
			pendingRawByID[p.rec.EventID] = p.raw
		}
		for _, ev := range p.events {
			if ev.event == nil {
				continue
			}
			pendingByID[ev.event.EventID] = p
			pendingRawByID[ev.event.EventID] = ev.raw
		}
		switch p.rec.Locator.Type {
		case pendingLocatorLifecycle:
			seq := p.rec.Locator.Sequence
			if seq <= int64(len(m.entries)) {
				idx := int(seq - 1)
				e := m.entries[idx]
				d, derr := e.Digest()
				if derr != nil {
					return nil, fmt.Errorf("%w: manifest entry %d: %v", ErrStorageIntegrityFailure, idx+1, derr)
				}
				if string(e.Kind) != p.rec.Locator.Kind || e.Prev != p.rec.Locator.Prev || d != p.rec.Locator.EntryDigest {
					return nil, fmt.Errorf("%w: pending lifecycle record %s does not name manifest entry %d",
						ErrStorageIntegrityFailure, p.rec.EventID, idx+1)
				}
				want, werr := LifecycleEventAt(m.entries, idx)
				if werr != nil {
					return nil, fmt.Errorf("%w: manifest entry %d event: %v", ErrStorageIntegrityFailure, idx+1, werr)
				}
				wantRaw, cerr := want.Canonical()
				if cerr != nil {
					return nil, fmt.Errorf("%w: manifest entry %d event: %v", ErrStorageIntegrityFailure, idx+1, cerr)
				}
				if !bytes.Equal(wantRaw, p.raw) {
					return nil, fmt.Errorf("%w: %w: pending lifecycle event %s does not match manifest entry %d",
						ErrStorageIntegrityFailure, delegationadminaudit.ErrConflict, p.rec.EventID, idx+1)
				}
				if previous := pendingByEntry[idx]; previous != nil {
					return nil, fmt.Errorf("%w: duplicate pending lifecycle records for manifest entry %d", ErrStorageIntegrityFailure, idx+1)
				}
				p.entryIndex = idx
				pendingByEntry[idx] = p
			} else if seq == int64(len(m.entries))+1 {
				prev := GenesisDigest
				if len(m.entries) > 0 {
					d, derr := m.entries[len(m.entries)-1].Digest()
					if derr != nil {
						return nil, fmt.Errorf("%w: manifest tail: %v", ErrStorageIntegrityFailure, derr)
					}
					prev = d
				}
				if p.rec.Locator.Prev != prev {
					return nil, fmt.Errorf("%w: pending lifecycle record %s does not extend the manifest",
						ErrStorageIntegrityFailure, p.rec.EventID)
				}
				p.discard = true
			} else {
				return nil, fmt.Errorf("%w: pending lifecycle record %s names manifest sequence %d",
					ErrStorageIntegrityFailure, p.rec.EventID, seq)
			}
		case pendingLocatorPolicyInit, pendingLocatorRecovery, pendingLocatorIssuance, pendingLocatorActivation, pendingLocatorProtection:
			// Policy, storage recovery, issuance and activation operations are
			// resolved by their own administrative paths, not by the lifecycle
			// audit plan. They still remain in pendingByID above so an admin
			// audit checkpoint lag authorized by their record can be settled.
		}
	}

	for i := range pendingDisk {
		p := &pendingDisk[i]
		// Activation pending records are resolved by the activation paths in P4,
		// which record the section 5.1 integrity_failure event before returning
		// a digest conflict; the lifecycle plan must not preempt that branch.
		if p.rec.Locator.Type == pendingLocatorActivation {
			continue
		}
		for _, ev := range p.events {
			if ev.event == nil {
				continue
			}
			if recRaw, found := recordRaw[ev.event.EventID]; found {
				if !bytes.Equal(recRaw, ev.raw) {
					return nil, fmt.Errorf("%w: %w: conflicting admin audit bytes for event %s",
						ErrStorageIntegrityFailure, delegationadminaudit.ErrConflict, ev.event.EventID)
				}
				if ev.event.EventID == p.rec.EventID {
					p.eventPresent = true
				}
			}
		}
		if len(p.events) == 0 {
			if recRaw, found := recordRaw[p.rec.EventID]; found {
				if !bytes.Equal(recRaw, p.raw) {
					return nil, fmt.Errorf("%w: %w: conflicting admin audit bytes for event %s",
						ErrStorageIntegrityFailure, delegationadminaudit.ErrConflict, p.rec.EventID)
				}
				p.eventPresent = true
			}
		}
		if p.discard && p.eventPresent {
			return nil, fmt.Errorf("%w: pending lifecycle event %s is in the admin audit without its manifest entry",
				ErrStorageIntegrityFailure, p.rec.EventID)
		}
	}

	existing, err := verifyLifecyclePrefix(m.entries, insp.Records)
	if err != nil {
		return nil, err
	}
	plan.existing = existing

	// Only pending records that match the journal authorize reconciling a
	// checkpoint that lags the journal.
	if insp.Ahead {
		for _, rec := range insp.Records {
			if rec.Seq <= insp.CheckpointSeq {
				continue
			}
			p := pendingByID[rec.Event.EventID]
			if p == nil {
				return nil, fmt.Errorf("%w: admin audit journal ahead of checkpoint without a matching pending record", ErrStorageIntegrityFailure)
			}
			raw := pendingRawByID[rec.Event.EventID]
			if raw == nil {
				raw = p.raw
			}
			if !bytes.Equal(recordRaw[rec.Event.EventID], raw) {
				if p.rec.Locator.Type == pendingLocatorActivation {
					continue
				}
				return nil, fmt.Errorf("%w: %w: conflicting admin audit bytes for event %s",
					ErrStorageIntegrityFailure, delegationadminaudit.ErrConflict, rec.Event.EventID)
			}
		}
		plan.reconcileCheckpoint = true
	}

	for i := range pendingDisk {
		p := &pendingDisk[i]
		switch p.rec.Locator.Type {
		case pendingLocatorLifecycle:
			if p.discard {
				plan.removePending = append(plan.removePending, p)
				continue
			}
			if p.entryIndex < existing {
				if !p.eventPresent {
					return nil, fmt.Errorf("%w: pending lifecycle event %s is missing from the admin audit prefix",
						ErrStorageIntegrityFailure, p.rec.EventID)
				}
				var missing []lifecycleExtra
				for _, ev := range p.events {
					if ev.event == nil || ev.event.EventID == p.rec.EventID {
						continue
					}
					if recRaw, found := recordRaw[ev.event.EventID]; found {
						if !bytes.Equal(recRaw, ev.raw) {
							return nil, fmt.Errorf("%w: %w: conflicting admin audit bytes for event %s",
								ErrStorageIntegrityFailure, delegationadminaudit.ErrConflict, ev.event.EventID)
						}
						continue
					}
					missing = append(missing, lifecycleExtra{event: ev.event, raw: ev.raw})
				}
				if len(missing) > 0 {
					plan.appends = append(plan.appends, lifecycleAppend{
						entryIndex: p.entryIndex, extras: missing, pending: p, skipPrimary: true,
					})
				} else {
					plan.removePending = append(plan.removePending, p)
				}
			} else if p.eventPresent {
				return nil, fmt.Errorf("%w: pending lifecycle event %s is outside the admin audit prefix",
					ErrStorageIntegrityFailure, p.rec.EventID)
			}
		}
	}
	for i := existing; i < len(m.entries); i++ {
		if p := pendingByEntry[i]; p != nil {
			var extras []lifecycleExtra
			for _, ev := range p.events {
				if ev.event != nil && ev.event.EventID != p.rec.EventID {
					extras = append(extras, lifecycleExtra{event: ev.event, raw: ev.raw})
				}
			}
			plan.appends = append(plan.appends, lifecycleAppend{
				entryIndex: i, event: p.event, raw: p.raw, extras: extras, pending: p,
			})
			continue
		}
		if bootstrapLifecycleEntry(m.entries[i]) {
			ev, evErr := LifecycleEventAt(m.entries, i)
			if evErr != nil {
				return nil, fmt.Errorf("%w: manifest entry %d: %v", ErrStorageIntegrityFailure, i+1, evErr)
			}
			raw, cerr := ev.Canonical()
			if cerr != nil {
				return nil, fmt.Errorf("%w: manifest entry %d event: %v", ErrStorageIntegrityFailure, i+1, cerr)
			}
			plan.appends = append(plan.appends, lifecycleAppend{entryIndex: i, event: ev, raw: raw})
			continue
		}
		return nil, fmt.Errorf("%w: manifest entry %d has no lifecycle event and no pending record", ErrStorageIntegrityFailure, i+1)
	}
	return plan, nil
}

func (p *lifecyclePlan) hasWork() bool {
	return p.reconcileCheckpoint || len(p.removePending) > 0 || len(p.appends) > 0
}

func appendAuditEventIdempotent(s *delegationadminaudit.Stream, ev *delegationadminaudit.Event, raw []byte) error {
	want, err := ev.Digest()
	if err != nil {
		return fmt.Errorf("%w: admin audit event digest: %v", ErrStorageIntegrityFailure, err)
	}
	existing, found, lerr := s.LookupDigest(ev.EventID)
	if lerr != nil {
		return fmt.Errorf("%w: admin audit lookup: %w", ErrStorageIntegrityFailure, lerr)
	}
	if found {
		if existing != want {
			return fmt.Errorf("%w: %w: conflicting admin audit event %s",
				ErrStorageIntegrityFailure, delegationadminaudit.ErrConflict, ev.EventID)
		}
		return nil
	}
	if _, aerr := s.Append(*ev); aerr != nil {
		if errors.Is(aerr, delegationadminaudit.ErrConflict) {
			return fmt.Errorf("%w: %w: append admin audit event: %w", ErrStorageIntegrityFailure, aerr, aerr)
		}
		return fmt.Errorf("%w: append admin audit event: %w", ErrStorageIntegrityFailure, aerr)
	}
	return nil
}

func applyLifecyclePlan(m *Manifest, opts StoreOptions, plan *lifecyclePlan) error {
	if !plan.hasWork() {
		return nil
	}
	var s *delegationadminaudit.Stream
	needStream := plan.reconcileCheckpoint || len(plan.appends) > 0
	if needStream {
		dir, cp := storePaths(opts.DataDir, StoreAdminAudit)
		var err error
		s, err = delegationadminaudit.Open(dir, cp, opts.NodeKey)
		if err != nil {
			return fmt.Errorf("%w: %w: admin audit: %w", ErrInconsistent, ErrStorageIntegrityFailure, err)
		}
		defer func() {
			if s != nil {
				_ = s.Close()
			}
		}()
	}
	for i := range plan.appends {
		ap := &plan.appends[i]
		if ap.policyInstall {
			// Policy pending records already carry their bytes; a freshly
			// written one is created by publishPolicyAuditEvent.
			if ap.pending == nil {
				return fmt.Errorf("%w: policy pending record missing", ErrStorageIntegrityFailure)
			}
		} else if ap.pending == nil {
			e := m.entries[ap.entryIndex]
			d, derr := e.Digest()
			if derr != nil {
				return fmt.Errorf("%w: manifest entry %d: %v", ErrStorageIntegrityFailure, ap.entryIndex+1, derr)
			}
			loc := pendingLocator{
				Type: pendingLocatorLifecycle, Kind: string(e.Kind),
				Sequence: int64(ap.entryIndex + 1), Prev: e.Prev, EntryDigest: d,
			}
			var rec pendingRecord
			var recRaw []byte
			var perr error
			if len(ap.extras) > 0 {
				raws := [][]byte{ap.raw}
				for _, x := range ap.extras {
					raws = append(raws, x.raw)
				}
				rec, recRaw, perr = newPendingRecordEvents(raws, loc, opts.NodeKey)
			} else {
				rec, recRaw, perr = newPendingRecord(ap.raw, loc, opts.NodeKey)
			}
			if perr != nil {
				return perr
			}
			if werr := writePendingRecord(opts.DataDir, rec.EventID, recRaw); werr != nil {
				return werr
			}
		}
		toAppend := make([]lifecycleExtra, 0, len(ap.extras)+1)
		if !ap.skipPrimary && ap.event != nil {
			toAppend = append(toAppend, lifecycleExtra{event: ap.event, raw: ap.raw})
		}
		toAppend = append(toAppend, ap.extras...)
		for i, x := range toAppend {
			if aerr := appendAuditEventIdempotent(s, x.event, x.raw); aerr != nil {
				return aerr
			}
			primary := i == 0 && !ap.skipPrimary && ap.event != nil
			if primary && !ap.policyInstall && ap.entryIndex >= 0 && faultAfterLifecycleEvent != nil {
				if ferr := faultAfterLifecycleEvent(m.entries[ap.entryIndex]); ferr != nil {
					return ferr
				}
			}
		}
		path := ""
		if ap.pending != nil {
			path = ap.pending.path
		} else {
			path = pendingPath(opts.DataDir, ap.event.EventID)
		}
		if rerr := removePendingRecord(path); rerr != nil {
			return rerr
		}
	}
	if s != nil {
		if cerr := s.Close(); cerr != nil {
			return fmt.Errorf("%w: %w: admin audit close: %w", ErrInconsistent, ErrStorageIntegrityFailure, cerr)
		}
		s = nil
	}
	for _, p := range plan.removePending {
		if rerr := removePendingRecord(p.path); rerr != nil {
			return rerr
		}
	}
	return nil
}

func reconcileLifecycleAudit(m *Manifest, opts StoreOptions) (bool, error) {
	plan, err := planLifecycleAudit(m, opts)
	if err != nil {
		return false, err
	}
	if !plan.hasWork() {
		return false, nil
	}
	if err := applyLifecyclePlan(m, opts, plan); err != nil {
		return false, err
	}
	return true, nil
}

// ResolvePendingLifecycleAudit resolves lifecycle_transition pending records
// and verifies the admin audit lifecycle prefix. It is shared by init recovery
// and recovery phase P4. Pending records of other locator types are ignored.
func ResolvePendingLifecycleAudit(m *Manifest, opts StoreOptions) (bool, error) {
	return reconcileLifecycleAudit(m, opts)
}

func publishLifecycleTransition(m *Manifest, opts StoreOptions, e Entry) (Entry, error) {
	return publishLifecycleTransitionWithEvents(m, opts, e, nil)
}

// PublishLifecycleTransition appends one manifest entry using the write-ahead
// lifecycle_transition protocol. Optional extra admin audit events (currently
// a single integrity_failure event for containment) are carried by the same
// pending record and appended atomically after the lifecycle event.
func PublishLifecycleTransition(m *Manifest, opts StoreOptions, e Entry, extras ...*delegationadminaudit.Event) (Entry, error) {
	return publishLifecycleTransitionWithEvents(m, opts, e, extras)
}

// PrepareLifecycleEntry fills and signs the entry header without publishing it,
// so callers can derive deterministic audit events from the exact entry bytes.
func PrepareLifecycleEntry(m *Manifest, e Entry) (Entry, error) {
	prepared, err := m.prepareEntry(e)
	if err != nil {
		return Entry{}, err
	}
	body, err := entryBody(prepared)
	if err != nil {
		return Entry{}, err
	}
	prepared.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(m.priv, body))
	return prepared, nil
}

func publishLifecycleTransitionWithEvents(m *Manifest, opts StoreOptions, e Entry, extras []*delegationadminaudit.Event) (Entry, error) {
	prepared, err := m.prepareEntry(e)
	if err != nil {
		return Entry{}, err
	}
	entryDigest, err := prepared.Digest()
	if err != nil {
		return Entry{}, err
	}
	var prevKind Kind
	if len(m.entries) > 0 {
		prevKind = m.entries[len(m.entries)-1].Kind
	}
	ev, err := DeterministicLifecycleEvent(prepared, prevKind)
	if err != nil {
		return Entry{}, fmt.Errorf("%w: lifecycle event: %v", ErrStorageIntegrityFailure, err)
	}
	raw, err := ev.Canonical()
	if err != nil {
		return Entry{}, fmt.Errorf("%w: lifecycle event: %v", ErrStorageIntegrityFailure, err)
	}
	raws := [][]byte{raw}
	for _, x := range extras {
		if x == nil {
			return Entry{}, fmt.Errorf("%w: nil lifecycle audit event", ErrStorageIntegrityFailure)
		}
		xr, cerr := x.Canonical()
		if cerr != nil {
			return Entry{}, fmt.Errorf("%w: lifecycle extra event: %v", ErrStorageIntegrityFailure, cerr)
		}
		raws = append(raws, xr)
	}
	loc := pendingLocator{
		Type: pendingLocatorLifecycle, Kind: string(prepared.Kind),
		Sequence: int64(len(m.entries) + 1), Prev: prepared.Prev, EntryDigest: entryDigest,
	}
	rec, recRaw, err := newPendingRecordEvents(raws, loc, opts.NodeKey)
	if err != nil {
		return Entry{}, err
	}
	if err := writePendingRecord(opts.DataDir, rec.EventID, recRaw); err != nil {
		return Entry{}, err
	}
	if faultAfterPendingWrite != nil {
		if ferr := faultAfterPendingWrite(prepared); ferr != nil {
			return Entry{}, ferr
		}
	}
	entry, err := appendManifestEntry(m, prepared)
	if err != nil {
		return Entry{}, err
	}
	actualDigest, err := entry.Digest()
	if err != nil || actualDigest != entryDigest {
		return Entry{}, fmt.Errorf("%w: published manifest entry digest changed", ErrStorageIntegrityFailure)
	}
	s, err := openAdminAuditStream(opts)
	if err != nil {
		return Entry{}, err
	}
	if err := appendAuditEventIdempotent(s, ev, raws[0]); err != nil {
		_ = s.Close()
		return Entry{}, err
	}
	if faultAfterLifecycleEvent != nil {
		if ferr := faultAfterLifecycleEvent(entry); ferr != nil {
			_ = s.Close()
			return Entry{}, ferr
		}
	}
	for i, x := range extras {
		if err := appendAuditEventIdempotent(s, x, raws[i+1]); err != nil {
			_ = s.Close()
			return Entry{}, err
		}
	}
	if err := s.Close(); err != nil {
		return Entry{}, fmt.Errorf("%w: %w: admin audit close: %w", ErrInconsistent, ErrStorageIntegrityFailure, err)
	}
	if err := removePendingRecord(pendingPath(m.dataDir, rec.EventID)); err != nil {
		return Entry{}, err
	}
	return entry, nil
}

func publishPolicyAuditEvent(m *Manifest, opts StoreOptions, policy *delegationpolicy.Policy, policyDigest string) error {
	actor := identity.Fingerprint(opts.NodeKey.Public().(ed25519.PublicKey))
	ev, err := PolicyInstallationEvent(policy, m.NodeID(), actor, policyDigest, "bootstrap")
	if err != nil {
		return err
	}
	raw, err := ev.Canonical()
	if err != nil {
		return err
	}
	loc := pendingLocator{
		Type: pendingLocatorPolicyInit, Kind: "policy_installation",
		PolicySeq: uint64(policy.Seq), PolicyDigest: policyDigest,
	}
	rec, recRaw, err := newPendingRecord(raw, loc, opts.NodeKey)
	if err != nil {
		return err
	}
	if err := writePendingRecord(opts.DataDir, rec.EventID, recRaw); err != nil {
		return err
	}
	s, err := openAdminAuditStream(opts)
	if err != nil {
		return err
	}
	if err := appendAuditEventIdempotent(s, ev, raw); err != nil {
		_ = s.Close()
		return err
	}
	if err := s.Close(); err != nil {
		return fmt.Errorf("%w: %w: admin audit close: %w", ErrInconsistent, ErrStorageIntegrityFailure, err)
	}
	if err := removePendingRecord(pendingPath(m.dataDir, rec.EventID)); err != nil {
		return err
	}
	return nil
}
