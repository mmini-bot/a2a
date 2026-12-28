package delegationprotection

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strconv"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/ids"
)

// Transition describes one effective protection-state change between two
// verified snapshots. Entries with Downgrade=true match Downgrade(prev, next)
// in stable order.
type Transition struct {
	Default                        bool
	Tuple                          Tuple
	From, To                       State
	FromUnavailable, ToUnavailable bool
	Downgrade                      bool
}

// Transitions compares verified snapshots in stable order using the same
// operation-aware fallback as Resolve and Downgrade.
func Transitions(prev, next *Change) []Transition {
	a, err := newSelector(prev)
	if err != nil {
		return nil
	}
	b, err := newSelector(next)
	if err != nil {
		return nil
	}
	var out []Transition
	if from, to := a.effective(Tuple{}), b.effective(Tuple{}); from != to {
		out = append(out, Transition{
			Default:   true,
			From:      from,
			To:        to,
			Downgrade: strength[from] > strength[to],
		})
	}
	compareTuple := func(t Tuple) {
		from, fromUnavailable := a.outcome(t)
		to, toUnavailable := b.outcome(t)
		if from == to && fromUnavailable == toUnavailable {
			return
		}
		out = append(out, Transition{
			Tuple:           t,
			From:            from,
			To:              to,
			FromUnavailable: fromUnavailable,
			ToUnavailable:   toUnavailable,
			Downgrade:       weakened(from, fromUnavailable, to, toUnavailable),
		})
	}
	done := map[Tuple]bool{}
	for _, r := range prev.Rules {
		t := r.tuple()
		if !done[t] {
			done[t] = true
			compareTuple(t)
		}
	}
	for _, r := range next.Rules {
		t := r.tuple()
		if !done[t] {
			done[t] = true
			compareTuple(t)
		}
	}
	return out
}

// AuditedApplyResult reports the protection change outcome alongside the
// canonical administrative audit events for that transition. AuditRecords
// contains records newly appended during this call; exact retries deduplicate
// already-recorded events by deterministic event ID and canonical digest.
type AuditedApplyResult struct {
	Notice       *ApplyNotice
	Transitions  []Transition
	Events       []delegationadminaudit.Event
	AuditRecords []delegationadminaudit.Record
}

func transitionEventID(c *Change, changeDigest string, tr Transition) (string, error) {
	at, err := ids.Parse(c.IssuedAt)
	if err != nil || at.IsZero() {
		return "", ErrInvalid
	}
	target := "default"
	if !tr.Default {
		target = "rule\n" + tr.Tuple.Operation + "\n" + tr.Tuple.MessageKind + "\n" + tr.Tuple.RepresentedAgent + "\n" + tr.Tuple.DestinationAgent
	}
	payload := "delegation-protection-admin-event-v1\n" +
		c.Domain + "\n" +
		c.ReceiverNode + "\n" +
		strconv.FormatUint(c.Revision, 10) + "\n" +
		changeDigest + "\n" +
		target
	sum := sha256.Sum256([]byte(payload))
	var b [16]byte
	var ms [8]byte
	binary.BigEndian.PutUint64(ms[:], uint64(at.UnixMilli()))
	copy(b[0:6], ms[2:8])
	copy(b[6:16], sum[0:10])
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func buildAuditEvents(prev, next *Change, changeDigest string, transitions []Transition, reason string) ([]delegationadminaudit.Event, error) {
	if prev == nil || next == nil || len(transitions) == 0 {
		return nil, ErrInvalid
	}
	events := make([]delegationadminaudit.Event, 0, len(transitions))
	for _, tr := range transitions {
		eventID, err := transitionEventID(next, changeDigest, tr)
		if err != nil {
			return nil, err
		}
		fromState := tr.From
		if tr.FromUnavailable {
			fromState = prev.DefaultState
		}
		toState := tr.To
		if tr.ToUnavailable {
			toState = next.DefaultState
		}
		kind := "protection_state_change"
		if tr.Downgrade {
			kind = "protection_downgrade"
		}
		ev := delegationadminaudit.Event{
			V:                  1,
			Type:               delegationadminaudit.EventType,
			EventID:            eventID,
			EventTime:          next.IssuedAt,
			ReceiverNode:       next.ReceiverNode,
			ActorKID:           next.KeyID,
			Kind:               kind,
			Domain:             next.Domain,
			ProtectionRevision: next.Revision,
			FromState:          string(fromState),
			ToState:            string(toState),
			Reason:             reason,
			DetailDigest:       changeDigest,
		}
		if _, err := ev.Canonical(); err != nil {
			return nil, err
		}
		events = append(events, ev)
	}
	return events, nil
}

// VerifyHeadAudit prevents restart from activating a journal append that
// committed before its audit completed. It never manufactures missing events.
func (s *Store) VerifyHeadAudit(audit *delegationadminaudit.Stream) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	prev, next, digest := s.previous, s.head, s.digest
	unlock()
	if prev == nil { // Genesis has no predecessor.
		return nil
	}
	transitions := Transitions(prev, next)
	if len(transitions) == 0 || audit == nil {
		return ErrInvalid
	}
	first, err := transitionEventID(next, digest, transitions[0])
	if err != nil {
		return err
	}
	_, reason, ok, err := audit.LookupDigestAndReason(first)
	if err != nil {
		return err
	}
	if !ok {
		return delegationadminaudit.ErrMissing
	}
	events, err := buildAuditEvents(prev, next, digest, transitions, reason)
	if err != nil {
		return err
	}
	for _, event := range events {
		want, err := event.Digest()
		if err != nil {
			return err
		}
		got, ok, err := audit.LookupDigest(event.EventID)
		if err != nil {
			return err
		}
		if !ok || got != want {
			return delegationadminaudit.ErrCorrupt
		}
	}
	return nil
}

// Fault-injection seams for the write-ahead protection apply protocol. They
// simulate a process crash at the two publication boundaries: after the
// protection journal commit and before the administrative audit append, and
// after the audit append and before removing the pending record. Nothing in
// production installs them.
var (
	faultAfterPendingPublish func(*Change) error
	faultAfterJournalCommit  func(*Change) error
	faultAfterAuditAppend    func(*Change) error
)

// InjectFaultAfterPendingPublish installs a fault seam after the node-signed
// pending record is written and synced, before the protection mutation runs.
// The returned function restores the previous seam.
func InjectFaultAfterPendingPublish(fn func(*Change) error) (restore func()) {
	prev := faultAfterPendingPublish
	faultAfterPendingPublish = fn
	return func() { faultAfterPendingPublish = prev }
}

// InjectFaultAfterJournalCommit installs a fault seam after the protection
// journal commits and before its audit event is appended. The returned
// function restores the previous seam.
func InjectFaultAfterJournalCommit(fn func(*Change) error) (restore func()) {
	prev := faultAfterJournalCommit
	faultAfterJournalCommit = fn
	return func() { faultAfterJournalCommit = prev }
}

// InjectFaultAfterAuditAppend installs a fault seam after the protection
// audit events are appended and before the pending record is removed. The
// returned function restores the previous seam.
func InjectFaultAfterAuditAppend(fn func(*Change) error) (restore func()) {
	prev := faultAfterAuditAppend
	faultAfterAuditAppend = fn
	return func() { faultAfterAuditAppend = prev }
}

type pendingProtectionEvent struct {
	event  *delegationadminaudit.Event
	raw    []byte
	digest string
}

func desiredProtectionEvents(events []delegationadminaudit.Event) ([]pendingProtectionEvent, [][]byte, error) {
	out := make([]pendingProtectionEvent, 0, len(events))
	raws := make([][]byte, 0, len(events))
	for i := range events {
		ev := events[i]
		raw, err := ev.Canonical()
		if err != nil {
			return nil, nil, err
		}
		d, err := ev.Digest()
		if err != nil {
			return nil, nil, err
		}
		ec := ev
		out = append(out, pendingProtectionEvent{event: &ec, raw: raw, digest: d})
		raws = append(raws, raw)
	}
	return out, raws, nil
}

func recordedProtectionEvents(p *delegationwriteahead.Pending) ([]pendingProtectionEvent, error) {
	if len(p.Events) == 0 {
		return nil, fmt.Errorf("%w: pending protection record %s carries no events", ErrInvalid, p.Record.EventID)
	}
	out := make([]pendingProtectionEvent, 0, len(p.Events))
	for i := range p.Events {
		pe := p.Events[i]
		if pe.Event == nil {
			return nil, fmt.Errorf("%w: pending protection record %s has a nil event", ErrInvalid, p.Record.EventID)
		}
		d := pe.Digest
		if d == "" {
			var err error
			d, err = pe.Event.Digest()
			if err != nil {
				return nil, err
			}
		}
		ev := *pe.Event
		raw := pe.Raw
		if len(raw) == 0 {
			var err error
			raw, err = ev.Canonical()
			if err != nil {
				return nil, err
			}
		}
		out = append(out, pendingProtectionEvent{event: &ev, raw: raw, digest: d})
	}
	return out, nil
}

const protectionConflictPrefix = "protection_pending_event_conflict"

// appendProtectionIntegrityFailure records the durable integrity_failure
// event required by section 5.1 when an administrative audit event ID already
// exists with a different canonical digest. It matches P4's
// appendRecordedEventToStream behavior.
func appendProtectionIntegrityFailure(s *delegationadminaudit.Stream, ev *delegationadminaudit.Event, existing, expected string) error {
	if ev == nil || s == nil {
		return fmt.Errorf("%w: missing conflict event", delegationwriteahead.ErrStorageIntegrityFailure)
	}
	seed := protectionConflictPrefix + "\n" + ev.EventID + "\n" + existing + "\n" + expected
	fe, err := delegationadminaudit.NewIntegrityFailureEvent(
		ev.ReceiverNode, ev.ActorKID, "protected-delegation", "audit_conflict", expected, ev.EventTime, seed)
	if err != nil {
		return fmt.Errorf("%w: integrity_failure event: %w", delegationwriteahead.ErrStorageIntegrityFailure, err)
	}
	fd, err := fe.Digest()
	if err != nil {
		return fmt.Errorf("%w: integrity_failure digest: %w", delegationwriteahead.ErrStorageIntegrityFailure, err)
	}
	got, found, err := s.LookupDigest(fe.EventID)
	if err != nil {
		return fmt.Errorf("%w: admin audit lookup: %w", delegationwriteahead.ErrStorageIntegrityFailure, err)
	}
	if found {
		if got == fd {
			return nil
		}
		return fmt.Errorf("%w: integrity_failure event conflict", delegationadminaudit.ErrConflict)
	}
	if _, err := s.Append(*fe); err != nil {
		return fmt.Errorf("%w: append integrity_failure: %w", delegationwriteahead.ErrStorageIntegrityFailure, err)
	}
	return nil
}

func appendProtectionEventsIdempotent(s *delegationadminaudit.Stream, events []pendingProtectionEvent) ([]delegationadminaudit.Record, error) {
	var records []delegationadminaudit.Record
	for i := range events {
		pe := events[i]
		existing, found, err := s.LookupDigest(pe.event.EventID)
		if err != nil {
			return records, err
		}
		if found {
			if existing != pe.digest {
				conflictErr := fmt.Errorf("%w: conflicting admin audit bytes for event %s",
					delegationadminaudit.ErrConflict, pe.event.EventID)
				if ferr := appendProtectionIntegrityFailure(s, pe.event, existing, pe.digest); ferr != nil {
					return records, errors.Join(conflictErr, ferr)
				}
				return records, conflictErr
			}
			if err := s.SyncCheckpoint(); err != nil {
				return records, err
			}
			continue
		}
		rec, err := s.Append(*pe.event)
		if err != nil {
			if errors.Is(err, delegationadminaudit.ErrConflict) {
				existing, found, lerr := s.LookupDigest(pe.event.EventID)
				if lerr == nil && found && existing != pe.digest {
					conflictErr := fmt.Errorf("%w: conflicting admin audit bytes for event %s",
						delegationadminaudit.ErrConflict, pe.event.EventID)
					if ferr := appendProtectionIntegrityFailure(s, pe.event, existing, pe.digest); ferr != nil {
						return records, errors.Join(conflictErr, ferr)
					}
					return records, conflictErr
				}
			}
			return records, err
		}
		records = append(records, rec)
	}
	return records, nil
}

// ApplyAudited applies an authorized protection change and durably records its
// administrative audit events (protection_state_change / protection_downgrade)
// through the section 5.1 write-ahead pending-record protocol. A node-signed
// pending record carries the canonical event bytes before the protection
// journal commits; the events are appended afterwards, deduplicated by digest
// (a differing event ID digest is ErrConflict), and the pending record is
// removed only after the audit events are durable. An exact retry completes or
// discards any matching pending record instead of regenerating its bytes.
func (s *Store) ApplyAudited(audit *delegationadminaudit.Stream, raw []byte, reason string) (*AuditedApplyResult, error) {
	if s == nil || audit == nil {
		return nil, ErrInvalid
	}
	// Verify audit storage health before mutating protection state.
	if _, _, err := audit.Head(); err != nil {
		return nil, err
	}

	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}

	dataDir := protectionPendingDataDir(s.checkpointPath)
	allPending, err := delegationwriteahead.ReadAll(dataDir, s.priv)
	if err != nil {
		unlock()
		return nil, fmt.Errorf("%w: protection pending records: %w", delegationwriteahead.ErrStorageIntegrityFailure, err)
	}
	pendingProtection := make([]delegationwriteahead.Pending, 0)
	for i := range allPending {
		if allPending[i].Record.Locator.Type == delegationwriteahead.LocatorProtection {
			pendingProtection = append(pendingProtection, allPending[i])
		}
	}
	sort.Slice(pendingProtection, func(i, j int) bool {
		ri, rj := pendingProtection[i].Record.Locator.ProtectionRevision, pendingProtection[j].Record.Locator.ProtectionRevision
		if ri != rj {
			return ri < rj
		}
		return pendingProtection[i].Record.EventID < pendingProtection[j].Record.EventID
	})
	var resolvedRecords []delegationadminaudit.Record
	var uncommitted []delegationwriteahead.Pending
	if len(pendingProtection) > 0 {
		insp, ierr := InspectRecovery(s.dir, s.checkpointPath, s.priv)
		if ierr != nil {
			unlock()
			return nil, fmt.Errorf("%w: protection pending inspect: %w", delegationwriteahead.ErrStorageIntegrityFailure, ierr)
		}
		for i := range pendingProtection {
			p := &pendingProtection[i]
			loc := p.Record.Locator
			committed, cerr := PendingProtectionCommitted(insp, loc.ProtectionRevision, loc.ProtectionDigest)
			if cerr != nil {
				unlock()
				return nil, fmt.Errorf("%w: %w", delegationwriteahead.ErrStorageIntegrityFailure, cerr)
			}
			if !committed {
				uncommitted = append(uncommitted, *p)
				continue
			}
			events, eerr := recordedProtectionEvents(p)
			if eerr != nil {
				unlock()
				return nil, eerr
			}
			recs, aerr := appendProtectionEventsIdempotent(audit, events)
			if aerr != nil {
				unlock()
				return nil, aerr
			}
			resolvedRecords = append(resolvedRecords, recs...)
			if rerr := delegationwriteahead.Remove(p.Path); rerr != nil {
				unlock()
				return nil, rerr
			}
		}
	}

	c, err := Verify(raw, s.priv.Public().(ed25519.PublicKey))
	if err != nil {
		unlock()
		return nil, err
	}
	digest, err := c.Digest()
	if err != nil {
		unlock()
		return nil, err
	}
	var prev, next *Change
	switch {
	case c.Revision < 2:
		unlock()
		return nil, ErrInvalid
	case c.Revision < s.head.Revision:
		unlock()
		return nil, ErrStaleRevision
	case c.Revision == s.head.Revision:
		if digest != s.digest {
			unlock()
			return nil, ErrConflict
		}
		if s.previous == nil {
			unlock()
			return nil, ErrInvalid
		}
		prev, next = s.previous, s.head
	default:
		if err := CheckSuccessor(s.head, c); err != nil {
			unlock()
			return nil, err
		}
		prev, next = s.head, c
	}
	transitions := Transitions(prev, next)
	if len(transitions) == 0 {
		unlock()
		return nil, ErrNoTransition
	}
	events, err := buildAuditEvents(prev, next, digest, transitions, reason)
	if err != nil {
		unlock()
		return nil, err
	}
	desired, desiredRaws, err := desiredProtectionEvents(events)
	if err != nil {
		unlock()
		return nil, err
	}

	var reuse *delegationwriteahead.Pending
	for i := range uncommitted {
		p := &uncommitted[i]
		loc := p.Record.Locator
		if loc.ProtectionRevision == c.Revision && loc.ProtectionDigest == digest {
			if reuse != nil {
				unlock()
				return nil, fmt.Errorf("%w: duplicate pending protection records for revision %d",
					delegationwriteahead.ErrStorageIntegrityFailure, c.Revision)
			}
			reuse = p
			continue
		}
		if rerr := delegationwriteahead.Remove(p.Path); rerr != nil {
			unlock()
			return nil, rerr
		}
	}

	var pendingEvents []pendingProtectionEvent
	var pendingPath string
	if reuse != nil {
		recorded, rerr := recordedProtectionEvents(reuse)
		if rerr != nil {
			unlock()
			return nil, rerr
		}
		if len(recorded) != len(desired) {
			unlock()
			return nil, fmt.Errorf("%w: %w: pending protection record event set does not match candidate",
				delegationwriteahead.ErrStorageIntegrityFailure, delegationadminaudit.ErrConflict)
		}
		for i := range desired {
			if recorded[i].event.EventID != desired[i].event.EventID || recorded[i].digest != desired[i].digest ||
				recorded[i].event.Reason != reason {
				unlock()
				return nil, delegationadminaudit.ErrConflict
			}
		}
		pendingEvents = recorded
		pendingPath = reuse.Path
	} else if c.Revision > s.head.Revision {
		loc := delegationwriteahead.Locator{
			Type:               delegationwriteahead.LocatorProtection,
			ProtectionRevision: c.Revision,
			ProtectionDigest:   digest,
		}
		rec, recRaw, nerr := delegationwriteahead.NewRecordWithEvents(desiredRaws, loc, s.priv)
		if nerr != nil {
			unlock()
			return nil, nerr
		}
		if werr := delegationwriteahead.Write(dataDir, rec.EventID, recRaw); werr != nil {
			unlock()
			return nil, werr
		}
		pendingEvents = desired
		pendingPath = delegationwriteahead.Path(dataDir, rec.EventID)
	} else {
		pendingEvents = desired
	}

	if pendingPath != "" && faultAfterPendingPublish != nil {
		if ferr := faultAfterPendingPublish(c); ferr != nil {
			unlock()
			return nil, ferr
		}
	}
	notice, applyErr := s.applyLocked(raw, c, digest)
	if notice == nil {
		unlock()
		return nil, applyErr
	}
	result := &AuditedApplyResult{
		Notice:       notice,
		Transitions:  transitions,
		Events:       events,
		AuditRecords: append([]delegationadminaudit.Record(nil), resolvedRecords...),
	}

	var auditErr error
	if notice.Applied && faultAfterJournalCommit != nil {
		if ferr := faultAfterJournalCommit(c); ferr != nil {
			auditErr = ferr
		}
	}
	if auditErr == nil {
		recs, aerr := appendProtectionEventsIdempotent(audit, pendingEvents)
		result.AuditRecords = append(result.AuditRecords, recs...)
		if aerr != nil {
			auditErr = errors.Join(auditErr, aerr)
		} else if pendingPath != "" {
			if faultAfterAuditAppend != nil {
				if ferr := faultAfterAuditAppend(c); ferr != nil {
					auditErr = ferr
				}
			}
			if auditErr == nil {
				if rerr := delegationwriteahead.Remove(pendingPath); rerr != nil {
					auditErr = rerr
				}
			}
		}
	}
	unlock()
	return result, errors.Join(applyErr, auditErr)
}

// VerifyHeadAuditRecords is the read-only form of VerifyHeadAudit over an
// already inspected administrative audit record list. It never opens or
// checkpoints a stream and never mutates storage.
func VerifyHeadAuditRecords(prev, next *Change, digest string, records []delegationadminaudit.Record) error {
	if prev == nil { // Genesis has no predecessor.
		return nil
	}
	if next == nil || records == nil {
		return ErrInvalid
	}
	transitions := Transitions(prev, next)
	if len(transitions) == 0 {
		return ErrInvalid
	}
	byID := make(map[string]string, len(records))
	for i := range records {
		ev := &records[i].Event
		d, err := ev.Digest()
		if err != nil {
			return err
		}
		byID[ev.EventID] = d
	}
	first, err := transitionEventID(next, digest, transitions[0])
	if err != nil {
		return err
	}
	if _, ok := byID[first]; !ok {
		return delegationadminaudit.ErrMissing
	}
	var reason string
	for i := range records {
		if records[i].Event.EventID == first {
			reason = records[i].Event.Reason
			break
		}
	}
	events, err := buildAuditEvents(prev, next, digest, transitions, reason)
	if err != nil {
		return err
	}
	for i := range events {
		want, err := events[i].Digest()
		if err != nil {
			return err
		}
		got, ok := byID[events[i].EventID]
		if !ok || got != want {
			return delegationadminaudit.ErrCorrupt
		}
	}
	return nil
}
