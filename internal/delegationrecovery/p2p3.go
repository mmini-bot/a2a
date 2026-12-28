package delegationrecovery

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

// Fault-injection seams for tests. Nothing in production installs them.
var (
	faultAfterPendingWrite         func(store string, ev *delegationadminaudit.Event) error
	faultAfterStoreRecovered       func(store string, ev *delegationadminaudit.Event) error
	faultAfterRecoveryEventAppend  func(store string, ev *delegationadminaudit.Event) error
	faultBeforePendingRemoval      func(store string, ev *delegationadminaudit.Event) error
	faultAfterStoreComplete        func(store string) error
	faultAfterFollowUpPendingWrite func(store string, ev *delegationadminaudit.Event) error
	faultAfterPendingRemoval       func(store string, ev *delegationadminaudit.Event) error
	faultBeforeP4                  func() error
	faultAfterPendingEventAppend   func(kind string, ev *delegationadminaudit.Event) error
	faultBeforePendingEventRemoval func(kind string, ev *delegationadminaudit.Event) error
)

func checkAdminPrefix(insp *delegationadminaudit.Inspection, seq uint64, digest string) error {
	if insp == nil {
		return fmt.Errorf("%w: missing admin audit inspection", delegationprovisioning.ErrStorageIntegrityFailure)
	}
	if seq == 0 {
		if digest == delegationadminaudit.GenesisLink {
			return nil
		}
		return fmt.Errorf("%w: storage_recovery target seq 0 digest does not prefix admin audit", delegationprovisioning.ErrStorageIntegrityFailure)
	}
	if seq > insp.HeadSeq || seq > uint64(len(insp.Records)) {
		return fmt.Errorf("%w: storage_recovery target seq %d is beyond admin audit head %d",
			delegationprovisioning.ErrStorageIntegrityFailure, seq, insp.HeadSeq)
	}
	if insp.Records[seq-1].Link != digest {
		return fmt.Errorf("%w: storage_recovery target seq %d digest does not prefix admin audit",
			delegationprovisioning.ErrStorageIntegrityFailure, seq)
	}
	return nil
}

func recoveryRecordChains(prev, cur *delegationwriteahead.Pending) bool {
	pl, cl := prev.Record.Locator, cur.Record.Locator
	if len(pl.Journals) == 0 || len(cl.Journals) == 0 {
		if len(pl.Journals) != len(cl.Journals) {
			return false
		}
		return cl.FromSeq == pl.ToSeq && cl.FromDigest == pl.ToDigest
	}
	if len(pl.Journals) != len(cl.Journals) {
		return false
	}
	prevByName := make(map[string]delegationwriteahead.RecoveryJournalTarget, len(pl.Journals))
	for _, jt := range pl.Journals {
		prevByName[jt.Journal] = jt
	}
	curByName := make(map[string]delegationwriteahead.RecoveryJournalTarget, len(cl.Journals))
	for _, jt := range cl.Journals {
		if _, dup := curByName[jt.Journal]; dup {
			return false
		}
		curByName[jt.Journal] = jt
	}
	if len(prevByName) != len(curByName) {
		return false
	}
	for name, c := range curByName {
		p, ok := prevByName[name]
		if !ok || c.FromSeq != p.ToSeq || c.FromDigest != p.ToDigest {
			return false
		}
	}
	return true
}

func recoveryRecordAdvances(prev, cur *delegationwriteahead.Pending) bool {
	pl, cl := prev.Record.Locator, cur.Record.Locator
	if len(pl.Journals) == 0 && len(cl.Journals) == 0 {
		return cl.ToSeq > pl.ToSeq
	}
	if len(pl.Journals) == 0 || len(cl.Journals) == 0 || len(pl.Journals) != len(cl.Journals) {
		return false
	}
	prevByName := make(map[string]delegationwriteahead.RecoveryJournalTarget, len(pl.Journals))
	for _, jt := range pl.Journals {
		prevByName[jt.Journal] = jt
	}
	advanced := false
	for _, c := range cl.Journals {
		p, ok := prevByName[c.Journal]
		if !ok || c.ToSeq < p.ToSeq {
			return false
		}
		if c.ToSeq == p.ToSeq {
			if c.ToDigest != p.ToDigest {
				return false
			}
			continue
		}
		advanced = true
	}
	return advanced
}

// orderStorageRecoveryRecords orders several storage_recovery pending records
// for one store into their authenticated chain and requires each successive
// record to target a strictly later state. Records are signed; the chain joins
// each record's from to the previous record's to.
func orderStorageRecoveryRecords(records []*delegationwriteahead.Pending, label string) ([]*delegationwriteahead.Pending, error) {
	if len(records) <= 1 {
		return records, nil
	}
	root := -1
	for i := range records {
		hasPred := false
		for j := range records {
			if i != j && recoveryRecordChains(records[j], records[i]) {
				hasPred = true
				break
			}
		}
		if !hasPred {
			if root >= 0 {
				return nil, fmt.Errorf("%w: multiple storage_recovery chains for store %s",
					delegationprovisioning.ErrStorageIntegrityFailure, label)
			}
			root = i
		}
	}
	if root < 0 {
		return nil, fmt.Errorf("%w: storage_recovery records for store %s do not form an acyclic chain",
			delegationprovisioning.ErrStorageIntegrityFailure, label)
	}
	ordered := make([]*delegationwriteahead.Pending, 0, len(records))
	used := make([]bool, len(records))
	cur := root
	for {
		if used[cur] {
			return nil, fmt.Errorf("%w: storage_recovery records for store %s contain a cycle",
				delegationprovisioning.ErrStorageIntegrityFailure, label)
		}
		used[cur] = true
		ordered = append(ordered, records[cur])
		next := -1
		for j := range records {
			if used[j] {
				continue
			}
			if recoveryRecordChains(records[cur], records[j]) {
				if next >= 0 {
					return nil, fmt.Errorf("%w: branching storage_recovery records for store %s",
						delegationprovisioning.ErrStorageIntegrityFailure, label)
				}
				next = j
			}
		}
		if next < 0 {
			break
		}
		if !recoveryRecordAdvances(records[cur], records[next]) {
			return nil, fmt.Errorf("%w: storage_recovery records for store %s are not in strictly ascending target order",
				delegationprovisioning.ErrStorageIntegrityFailure, label)
		}
		cur = next
	}
	if len(ordered) != len(records) {
		return nil, fmt.Errorf("%w: disconnected storage_recovery records for store %s",
			delegationprovisioning.ErrStorageIntegrityFailure, label)
	}
	return ordered, nil
}

func newStorageRecoveryPending(opts *Options, label string, fromSeq uint64, fromDigest string,
	toSeq uint64, toDigest string) (*delegationwriteahead.Pending, error) {
	return newStorageRecoveryPendingWithJournals(opts, label, fromSeq, fromDigest, toSeq, toDigest, nil)
}

func newStorageRecoveryPendingWithJournals(opts *Options, label string, fromSeq uint64, fromDigest string,
	toSeq uint64, toDigest string, journals []delegationwriteahead.RecoveryJournalTarget) (*delegationwriteahead.Pending, error) {
	eventTime := ids.Now()
	actorKID := identity.Fingerprint(opts.NodeKey.Public().(ed25519.PublicKey))
	ev, err := delegationadminaudit.NewStorageRecoveryEvent(opts.NodeID, actorKID, label, toSeq, toDigest, eventTime, "startup_recovery")
	if err != nil {
		return nil, err
	}
	raw, err := ev.Canonical()
	if err != nil {
		return nil, err
	}
	digest, err := ev.Digest()
	if err != nil {
		return nil, err
	}
	loc := delegationwriteahead.Locator{
		Type: delegationwriteahead.LocatorRecovery, Store: label,
		FromSeq: fromSeq, FromDigest: fromDigest, ToSeq: toSeq, ToDigest: toDigest,
		Journals: journals,
	}
	rec, recRaw, err := delegationwriteahead.NewRecord(raw, loc, opts.NodeKey)
	if err != nil {
		return nil, err
	}
	if err := delegationwriteahead.Write(opts.DataDir, rec.EventID, recRaw); err != nil {
		return nil, err
	}
	if faultAfterPendingWrite != nil {
		if ferr := faultAfterPendingWrite(label, ev); ferr != nil {
			return nil, ferr
		}
	}
	return &delegationwriteahead.Pending{
		Path: delegationwriteahead.Path(opts.DataDir, rec.EventID), Record: rec,
		Event: ev, Raw: raw, Digest: digest,
	}, nil
}

func admissionJournalTargets(state *storeState, prev *delegationwriteahead.Locator) ([]delegationwriteahead.RecoveryJournalTarget, delegationwriteahead.Locator, error) {
	prevByName := map[string]delegationwriteahead.RecoveryJournalTarget{}
	if prev != nil {
		for _, jt := range prev.Journals {
			prevByName[jt.Journal] = jt
		}
	}
	targets := make([]delegationwriteahead.RecoveryJournalTarget, 0, len(state.journals))
	chosen := -1
	for _, j := range state.journals {
		fromSeq, fromDigest := j.checkpointSeq, j.checkpointDigest
		if pj, ok := prevByName[j.name]; ok {
			fromSeq, fromDigest = pj.ToSeq, pj.ToDigest
		}
		jt := delegationwriteahead.RecoveryJournalTarget{
			Journal: j.name, FromSeq: fromSeq, FromDigest: fromDigest,
			ToSeq: j.headSeq, ToDigest: j.headDigest,
		}
		advanced := j.headSeq > fromSeq || (j.headSeq == fromSeq && j.headDigest != fromDigest)
		if chosen < 0 && j.name == "admission" && j.needsRecovery && advanced {
			chosen = len(targets)
		}
		targets = append(targets, jt)
	}
	if chosen < 0 {
		for i, jt := range targets {
			if jt.ToSeq > jt.FromSeq || (jt.ToSeq == jt.FromSeq && jt.ToDigest != jt.FromDigest) {
				chosen = i
				break
			}
		}
	}
	if chosen < 0 {
		for i, j := range state.journals {
			if j.needsRecovery {
				chosen = i
				break
			}
		}
	}
	if chosen < 0 {
		chosen = 0
	}
	c := targets[chosen]
	loc := delegationwriteahead.Locator{
		FromSeq: c.FromSeq, FromDigest: c.FromDigest,
		ToSeq: c.ToSeq, ToDigest: c.ToDigest,
	}
	return targets, loc, nil
}

func newStorageRecoveryPendingForState(opts *Options, label string, state *storeState) (*delegationwriteahead.Pending, error) {
	if len(state.journals) == 0 {
		return newStorageRecoveryPending(opts, label,
			state.checkpointSeq, state.checkpointDigest, state.headSeq, state.headDigest)
	}
	targets, loc, err := admissionJournalTargets(state, nil)
	if err != nil {
		return nil, err
	}
	return newStorageRecoveryPendingWithJournals(opts, label,
		loc.FromSeq, loc.FromDigest, loc.ToSeq, loc.ToDigest, targets)
}

func newFollowupStorageRecoveryPending(opts *Options, label string, prev delegationwriteahead.Locator, state *storeState) (*delegationwriteahead.Pending, error) {
	if len(state.journals) == 0 {
		return newStorageRecoveryPending(opts, label,
			prev.ToSeq, prev.ToDigest, state.headSeq, state.headDigest)
	}
	targets, loc, err := admissionJournalTargets(state, &prev)
	if err != nil {
		return nil, err
	}
	return newStorageRecoveryPendingWithJournals(opts, label,
		loc.FromSeq, loc.FromDigest, loc.ToSeq, loc.ToDigest, targets)
}

func appendIntegrityFailureStream(s *delegationadminaudit.Stream, opts *Options, reason, detail, eventTime, seed string) error {
	actorKID := identity.Fingerprint(opts.NodeKey.Public().(ed25519.PublicKey))
	ev, err := delegationadminaudit.NewIntegrityFailureEvent(opts.NodeID, actorKID, "protected-delegation", reason, detail, eventTime, seed)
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

// appendRecordedEventToStream appends the exact recorded event bytes. An
// existing event id with the same digest is a no-op; a different digest is
// ErrConflict and appends an integrity_failure event.
func appendRecordedEventToStream(s *delegationadminaudit.Stream, opts *Options, ev *delegationadminaudit.Event,
	expectedDigest, conflictPrefix string) error {
	existing, found, err := s.LookupDigest(ev.EventID)
	if err != nil {
		return fmt.Errorf("%w: admin audit lookup: %w", delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	if found {
		if existing == expectedDigest {
			return nil
		}
		conflictErr := fmt.Errorf("%w: %w: conflicting admin audit bytes for event %s",
			delegationprovisioning.ErrStorageIntegrityFailure, delegationadminaudit.ErrConflict, ev.EventID)
		seed := conflictPrefix + "\n" + ev.EventID + "\n" + existing + "\n" + expectedDigest
		if ferr := appendIntegrityFailureStream(s, opts, "audit_conflict", expectedDigest, ev.EventTime, seed); ferr != nil {
			return errors.Join(conflictErr, ferr)
		}
		return conflictErr
	}
	if _, err := s.Append(*ev); err != nil {
		if errors.Is(err, delegationadminaudit.ErrConflict) {
			return fmt.Errorf("%w: %w: append admin audit event: %w",
				delegationprovisioning.ErrStorageIntegrityFailure, delegationadminaudit.ErrConflict, err)
		}
		return fmt.Errorf("%w: append admin audit event: %w", delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	return nil
}

func processAdminRecovery(opts *Options, st *state, p *delegationwriteahead.Pending) error {
	dir, cp := storePaths(opts.DataDir, labelAdminAudit)
	s, err := delegationadminaudit.Open(dir, cp, opts.NodeKey)
	if err != nil {
		return fmt.Errorf("%w: %w: admin audit recovery open: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = s.Close()
		}
	}()
	if faultAfterStoreRecovered != nil {
		if ferr := faultAfterStoreRecovered(labelAdminAudit, p.Event); ferr != nil {
			return ferr
		}
	}
	if err := appendRecordedEventToStream(s, opts, p.Event, p.Digest, "storage_recovery_event_conflict"); err != nil {
		return err
	}
	if faultAfterRecoveryEventAppend != nil {
		if ferr := faultAfterRecoveryEventAppend(labelAdminAudit, p.Event); ferr != nil {
			return ferr
		}
	}
	if faultBeforePendingRemoval != nil {
		if ferr := faultBeforePendingRemoval(labelAdminAudit, p.Event); ferr != nil {
			return ferr
		}
	}
	if err := delegationwriteahead.Remove(p.Path); err != nil {
		return err
	}
	st.recordRecovered(labelAdminAudit)
	closed = true
	if cerr := s.Close(); cerr != nil {
		return fmt.Errorf("%w: admin audit close: %w", delegationprovisioning.ErrStorageIntegrityFailure, cerr)
	}
	return nil
}

func p2(opts *Options, st *state) error {
	label := labelAdminAudit
	recs := st.storageRecords[label]
	if len(recs) == 0 {
		insp := st.adminInspect
		if insp == nil || !insp.Ahead {
			return nil
		}
		p, err := newStorageRecoveryPending(opts, label,
			insp.CheckpointSeq, insp.CheckpointDigest, insp.HeadSeq, insp.HeadDigest)
		if err != nil {
			return err
		}
		recs = []*delegationwriteahead.Pending{p}
		st.storageRecords[label] = recs
	}
	for _, p := range recs {
		// Validate each record's own from/to against a fresh read-only
		// inspection so chained admin records can be resumed in order.
		insp, err := delegationadminaudit.InspectAllowAhead(
			filepath.Join(opts.DataDir, "state", "delegation-admin-audit"),
			filepath.Join(opts.DataDir, "protected", "delegation-admin-audit.head"), opts.NodeKey)
		if err != nil {
			return fmt.Errorf("%w: %w: admin audit inspect: %w", delegationprovisioning.ErrInconsistent,
				delegationprovisioning.ErrStorageIntegrityFailure, err)
		}
		if err := checkAdminPrefix(insp, p.Record.Locator.FromSeq, p.Record.Locator.FromDigest); err != nil {
			return err
		}
		if err := checkAdminPrefix(insp, p.Record.Locator.ToSeq, p.Record.Locator.ToDigest); err != nil {
			return err
		}
		if err := processAdminRecovery(opts, st, p); err != nil {
			return err
		}
	}
	delete(st.storageRecords, label)
	return nil
}

func processDependentRecovery(opts *Options, st *state, adapter *storeAdapter, p *delegationwriteahead.Pending, hasNext bool) (*delegationwriteahead.Pending, error) {
	if err := adapter.recover(); err != nil {
		return nil, fmt.Errorf("%w: %w: recover store %s: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, adapter.label, err)
	}
	if faultAfterStoreRecovered != nil {
		if ferr := faultAfterStoreRecovered(adapter.label, p.Event); ferr != nil {
			return nil, ferr
		}
	}
	var follow *delegationwriteahead.Pending
	if !hasNext {
		nextState, err := adapter.inspect()
		if err != nil {
			return nil, err
		}
		if recoveryStateBeyondRecord(nextState, p.Record.Locator) {
			// Persist the chained follow-up record before completing this record
			// or removing its pending file so a crash cannot leave gap in audit
			// coverage for the remaining advancement.
			follow, err = newFollowupStorageRecoveryPending(opts, adapter.label, p.Record.Locator, nextState)
			if err != nil {
				return nil, err
			}
			if faultAfterFollowUpPendingWrite != nil {
				if ferr := faultAfterFollowUpPendingWrite(adapter.label, follow.Event); ferr != nil {
					return nil, ferr
				}
			}
		}
	}
	dir, cp := storePaths(opts.DataDir, labelAdminAudit)
	s, err := delegationadminaudit.Open(dir, cp, opts.NodeKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: admin audit recovery open: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = s.Close()
		}
	}()
	if err := appendRecordedEventToStream(s, opts, p.Event, p.Digest, "storage_recovery_event_conflict"); err != nil {
		return nil, err
	}
	if faultAfterRecoveryEventAppend != nil {
		if ferr := faultAfterRecoveryEventAppend(adapter.label, p.Event); ferr != nil {
			return nil, ferr
		}
	}
	if faultBeforePendingRemoval != nil {
		if ferr := faultBeforePendingRemoval(adapter.label, p.Event); ferr != nil {
			return nil, ferr
		}
	}
	if err := delegationwriteahead.Remove(p.Path); err != nil {
		return nil, err
	}
	if faultAfterPendingRemoval != nil {
		if ferr := faultAfterPendingRemoval(adapter.label, p.Event); ferr != nil {
			return nil, ferr
		}
	}
	st.recordRecovered(adapter.label)
	closed = true
	if cerr := s.Close(); cerr != nil {
		return nil, fmt.Errorf("%w: admin audit close: %w", delegationprovisioning.ErrStorageIntegrityFailure, cerr)
	}
	return follow, nil
}

func p3(opts *Options, st *state) error {
	adapters := buildStoreAdapters(opts)
	order := []string{
		labelPolicy, labelProtection, labelStatus, labelIssuance, labelIntents,
		labelReceiverAudit, labelAdmission, labelAvailability, labelClock,
	}
	for _, label := range order {
		if !st.recoverySet[label] {
			continue
		}
		adapter := adapters[label]
		if adapter == nil {
			continue
		}
		recs := st.storageRecords[label]
		if len(recs) == 0 {
			state, err := adapter.inspect()
			if err != nil {
				return err
			}
			if !state.needsRecovery {
				continue
			}
			p, err := newStorageRecoveryPendingForState(opts, label, state)
			if err != nil {
				return err
			}
			recs = []*delegationwriteahead.Pending{p}
			st.storageRecords[label] = recs
		}
		for i := 0; i < len(recs); i++ {
			p := recs[i]
			inspectState, err := adapter.inspectPending()
			if err != nil {
				return err
			}
			if err := checkRecoveryTargets(inspectState, p.Record.Locator); err != nil {
				return err
			}
			follow, err := processDependentRecovery(opts, st, adapter, p, i+1 < len(recs))
			if err != nil {
				return err
			}
			if follow != nil {
				recs = append(recs, follow)
				st.storageRecords[label] = recs
			}
		}
		delete(st.storageRecords, label)
		if faultAfterStoreComplete != nil {
			if ferr := faultAfterStoreComplete(label); ferr != nil {
				return ferr
			}
		}
	}
	return nil
}
