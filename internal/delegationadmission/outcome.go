package delegationadmission

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

const outcomeFileName = "outcomes.journal"
const maxOutcomeBytes = 24 << 10

var outcomeKeys = []string{"seq", "domain", "origin_node", "receiver_node", "request_id", "msg_id",
	"action_digest", "envelope_digest", "decision", "reason", "at", "audit"}

// Outcome binds a retry, recovery, or redelivery decision to its audit event.
type Outcome struct {
	Seq            uint64                 `json:"seq"`
	Domain         string                 `json:"domain"`
	OriginNode     string                 `json:"origin_node"`
	ReceiverNode   string                 `json:"receiver_node"`
	RequestID      string                 `json:"request_id"`
	MsgID          string                 `json:"msg_id"`
	ActionDigest   string                 `json:"action_digest"`
	EnvelopeDigest string                 `json:"envelope_digest"`
	Decision       string                 `json:"decision"`
	Reason         string                 `json:"reason"`
	At             string                 `json:"at"`
	Audit          *delegationaudit.Event `json:"audit"`
}

func (r Outcome) key() requestKey { return requestKey{r.Domain, r.OriginNode, r.RequestID} }
func (r Outcome) clone() *Outcome {
	if r.Audit != nil {
		e := *r.Audit
		r.Audit = &e
	}
	return &r
}

func (r Outcome) validate() error {
	switch {
	case r.Seq == 0:
		return fmt.Errorf("%w: outcome sequence", ErrInvalid)
	case !validToken(r.Domain):
		return fmt.Errorf("%w: domain", ErrInvalid)
	case !identity.ValidNodeID(r.OriginNode) || !identity.ValidNodeID(r.ReceiverNode):
		return fmt.Errorf("%w: node", ErrInvalid)
	case !validUUIDv7(r.RequestID) || !validUUIDv7(r.MsgID) || r.RequestID == r.MsgID:
		return fmt.Errorf("%w: request or transport id", ErrInvalid)
	case !digestRe.MatchString(r.ActionDigest) || !digestRe.MatchString(r.EnvelopeDigest):
		return fmt.Errorf("%w: digest", ErrInvalid)
	case r.Decision != "retry" && r.Decision != "recovery" && r.Decision != "redelivery":
		return fmt.Errorf("%w: decision", ErrInvalid)
	case !reasonRe.MatchString(r.Reason):
		return fmt.Errorf("%w: reason", ErrInvalid)
	}
	if t, err := ids.Parse(r.At); err != nil || ids.Format(t) != r.At {
		return fmt.Errorf("%w: at", ErrInvalid)
	}
	e := r.Audit
	if err := e.Validate(); err != nil {
		return fmt.Errorf("%w: audit: %w", ErrInvalid, err)
	}
	if e.Decision != r.Decision || e.ReceiverNode != r.ReceiverNode || e.AuthenticatedNode != r.OriginNode ||
		e.RequestID != r.RequestID || e.MsgID != r.MsgID || e.ActionDigest != r.ActionDigest ||
		e.Reason != r.Reason || e.EventTime != r.At {
		return fmt.Errorf("%w: outcome audit binding", ErrInvalid)
	}
	return nil
}

func decodeOutcome(line []byte) (Outcome, error) {
	var r Outcome
	if len(line) > maxOutcomeBytes {
		return r, ErrCorrupt
	}
	v, err := jcs.Decode(line)
	if err != nil || !exactObject(v, outcomeKeys) {
		return r, ErrCorrupt
	}
	wire := struct {
		*Outcome
		Audit json.RawMessage `json:"audit"`
	}{Outcome: &r}
	if json.Unmarshal(line, &wire) != nil {
		return r, ErrCorrupt
	}
	r.Audit, err = delegationaudit.Parse(wire.Audit)
	if err != nil || r.validate() != nil {
		return r, ErrCorrupt
	}
	return r, nil
}

// sameOutcomeAuditSource requires an outcome event to retain the verified
// decision evidence of the historical record it recovers. Only the event
// identity, time, decision, reason, and verification stage may differ.
func sameOutcomeAuditSource(a, b *delegationaudit.Event) bool {
	if a == nil || b == nil {
		return false
	}
	x, y := *a, *b
	x.EventID, y.EventID = "", ""
	x.EventTime, y.EventTime = "", ""
	x.Decision, y.Decision = "", ""
	x.Reason, y.Reason = "", ""
	x.VerificationStage, y.VerificationStage = "", ""
	return x == y
}

func (s *Store) outcomeBinding(r Outcome) error {
	switch r.Decision {
	case "retry":
		return nil
	case "redelivery":
		a := s.requests[r.key()]
		if a == nil || a.ReceiverNode != r.ReceiverNode || a.MsgID != r.MsgID ||
			a.ActionDigest != r.ActionDigest || a.EnvelopeDigest != r.EnvelopeDigest ||
			!sameOutcomeAuditSource(r.Audit, a.Audit) {
			return fmt.Errorf("%w: redelivery binding", ErrInvalid)
		}
		return nil
	case "recovery":
		if a := s.requests[r.key()]; a != nil && a.ReceiverNode == r.ReceiverNode && a.MsgID == r.MsgID &&
			a.ActionDigest == r.ActionDigest && a.EnvelopeDigest == r.EnvelopeDigest &&
			sameOutcomeAuditSource(r.Audit, a.Audit) {
			return nil
		}
		if b := s.rejections.requests[r.key()]; b != nil && b.ReceiverNode == r.ReceiverNode &&
			b.MsgID == r.MsgID && b.ActionDigest == r.ActionDigest && b.EnvelopeDigest == r.EnvelopeDigest &&
			sameOutcomeAuditSource(r.Audit, b.Audit) {
			return nil
		}
		return fmt.Errorf("%w: recovery binding", ErrInvalid)
	}
	return fmt.Errorf("%w: decision", ErrInvalid)
}

type outcomeStore struct {
	journalState
	owner  *Store
	events map[string]*Outcome
}

func (j *outcomeStore) replay() error {
	return j.scan(maxOutcomeBytes, func(line []byte, seq uint64) bool {
		r, err := decodeOutcome(line)
		return err == nil && r.Seq == seq && j.claim(&r, false) == nil
	})
}

func (j *outcomeStore) claim(r *Outcome, persist bool) error {
	if j.events[r.Audit.EventID] != nil || j.owner.auditIDs[r.Audit.EventID] {
		return ErrRequestConflict
	}
	if err := j.owner.outcomeBinding(*r); err != nil {
		return err
	}
	if persist {
		line, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if _, err := decodeOutcome(line); err != nil {
			return fmt.Errorf("%w: unreplayable outcome", ErrInvalid)
		}
		if err := j.appendLine(append(line, '\n')); err != nil {
			return err
		}
	}
	j.owner.auditIDs[r.Audit.EventID] = true
	j.owner.pending = append(j.owner.pending, r.Audit)
	j.events[r.Audit.EventID] = r
	return nil
}

// RecordOutcome records a structured retry, recovery, or redelivery decision
// with its audit event. An exact retry with the same audit event ID repairs a
// missing audit stream update or checkpoint and returns the original outcome.
// An audit or checkpoint failure leaves the outcome committed and fails closed.
// The time parameter is reserved for retention.
func (s *Store) RecordOutcome(rec Outcome, now time.Time) (*Outcome, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock()
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	if err := s.syncPending(); err != nil {
		return nil, false, err
	}
	j := &s.outcomes
	if rec.Audit == nil {
		return nil, false, fmt.Errorf("%w: audit: %w", ErrInvalid, delegationaudit.ErrInvalid)
	}
	if old := j.events[rec.Audit.EventID]; old != nil {
		rec.Seq, rec.At = old.Seq, old.At
		if *rec.Audit != *old.Audit {
			return nil, false, ErrRequestConflict
		}
		rec.Audit = old.Audit
		if rec != *old {
			return nil, false, ErrRequestConflict
		}
		s.pending = append(s.pending, old.Audit)
		if err := s.syncPending(); err != nil {
			return nil, false, err
		}
		if j.cpSeq < j.seq {
			if err := j.writeCheckpoint(false); err != nil {
				return nil, false, err
			}
		}
		return old.clone(), false, nil
	}
	rec.Seq = j.seq + 1
	if err := rec.validate(); err != nil {
		return nil, false, err
	}
	stored := rec.clone()
	if err := j.claim(stored, true); err != nil {
		return nil, false, err
	}
	if err := s.syncPending(); err != nil {
		return nil, false, err
	}
	if j.cpSeq < j.seq {
		if err := j.writeCheckpoint(false); err != nil {
			return nil, false, err
		}
	}
	return stored.clone(), true, nil
}

// LookupOutcome returns a private copy of an outcome by its audit event ID.
func (s *Store) LookupOutcome(eventID string) (*Outcome, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock()
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	r := s.outcomes.events[eventID]
	if r == nil {
		return nil, false, nil
	}
	return r.clone(), true, nil
}
