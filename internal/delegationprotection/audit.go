package delegationprotection

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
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

// ApplyAudited applies an authorized protection change and durably records its
// administrative audit events (protection_state_change / protection_downgrade).
// It fails closed before mutating the protection journal if audit storage is
// unavailable, if the change is unauthorized, or if it has no effective state
// transition. When Apply commits to the journal but returns a checkpoint error,
// audit events are still durably recorded. Exact retries repair publication and
// deduplicate audit records by deterministic event ID and canonical digest.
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
	notice, applyErr := s.applyLocked(raw, c, digest)
	unlock()
	if notice == nil {
		return nil, applyErr
	}

	var records []delegationadminaudit.Record
	var auditErr error
	for _, ev := range events {
		wantDigest, err := ev.Digest()
		if err != nil {
			auditErr = errors.Join(auditErr, err)
			break
		}
		gotDigest, exists, err := audit.LookupDigest(ev.EventID)
		if err != nil {
			auditErr = errors.Join(auditErr, err)
			break
		}
		if exists {
			if gotDigest != wantDigest {
				auditErr = errors.Join(auditErr, delegationadminaudit.ErrConflict)
				break
			}
			if err := audit.SyncCheckpoint(); err != nil {
				auditErr = errors.Join(auditErr, err)
				break
			}
			continue
		}
		rec, err := audit.Append(ev)
		if err != nil {
			auditErr = errors.Join(auditErr, err)
			break
		}
		records = append(records, rec)
	}

	return &AuditedApplyResult{
		Notice:       notice,
		Transitions:  transitions,
		Events:       events,
		AuditRecords: records,
	}, errors.Join(applyErr, auditErr)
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
