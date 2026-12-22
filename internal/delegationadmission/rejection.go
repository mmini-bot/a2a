package delegationadmission

import (
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

const rejectionFileName = "rejections.journal"
const maxRejectionBytes = 24 << 10

var reasonRe = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
var rejectionKeys = []string{"seq", "domain", "origin_node", "receiver_node", "request_id", "msg_id", "action_digest", "envelope_digest", "reason", "at", "audit"}

// Rejection binds a terminal denial to the original transport evidence.
type Rejection struct {
	Seq            uint64                 `json:"seq"`
	Domain         string                 `json:"domain"`
	OriginNode     string                 `json:"origin_node"`
	ReceiverNode   string                 `json:"receiver_node"`
	RequestID      string                 `json:"request_id"`
	MsgID          string                 `json:"msg_id"`
	ActionDigest   string                 `json:"action_digest"`
	EnvelopeDigest string                 `json:"envelope_digest"`
	Reason         string                 `json:"reason"`
	At             string                 `json:"at"`
	Audit          *delegationaudit.Event `json:"audit"`
}

func (r Rejection) key() requestKey { return requestKey{r.Domain, r.OriginNode, r.RequestID} }
func (r Rejection) clone() *Rejection {
	if r.Audit != nil {
		e := *r.Audit
		r.Audit = &e
	}
	return &r
}

func (r Rejection) validate() error {
	switch {
	case r.Seq == 0:
		return fmt.Errorf("%w: rejection sequence", ErrInvalid)
	case !validToken(r.Domain):
		return fmt.Errorf("%w: domain", ErrInvalid)
	case !identity.ValidNodeID(r.OriginNode) || !identity.ValidNodeID(r.ReceiverNode):
		return fmt.Errorf("%w: node", ErrInvalid)
	case !validUUIDv7(r.RequestID) || !validUUIDv7(r.MsgID) || r.RequestID == r.MsgID:
		return fmt.Errorf("%w: request or transport id", ErrInvalid)
	case !digestRe.MatchString(r.ActionDigest) || !digestRe.MatchString(r.EnvelopeDigest):
		return fmt.Errorf("%w: digest", ErrInvalid)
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
	if e.Decision != "denial" || e.ReceiverNode != r.ReceiverNode || e.AuthenticatedNode != r.OriginNode ||
		e.RequestID != r.RequestID || e.MsgID != r.MsgID || e.ActionDigest != r.ActionDigest || e.Reason != r.Reason {
		return fmt.Errorf("%w: rejection audit binding", ErrInvalid)
	}
	return nil
}

func decodeRejection(line []byte) (Rejection, error) {
	var r Rejection
	if len(line) > maxRejectionBytes {
		return r, ErrCorrupt
	}
	v, err := jcs.Decode(line)
	if err != nil || !exactObject(v, rejectionKeys) {
		return r, ErrCorrupt
	}
	wire := struct {
		*Rejection
		Audit json.RawMessage `json:"audit"`
	}{Rejection: &r}
	if json.Unmarshal(line, &wire) != nil {
		return r, ErrCorrupt
	}
	r.Audit, err = delegationaudit.Parse(wire.Audit)
	if err != nil || r.validate() != nil {
		return r, ErrCorrupt
	}
	return r, nil
}

type rejectionStore struct {
	journalState
	owner    *Store
	requests map[requestKey]*Rejection
	messages map[[2]string]bool
}

func (j *rejectionStore) replay() error {
	return j.scan(maxRejectionBytes, func(line []byte, seq uint64) bool {
		r, err := decodeRejection(line)
		return err == nil && r.Seq == seq && j.claim(&r, false) == nil
	})
}

func (j *rejectionStore) claim(r *Rejection, persist bool) error {
	msg := [2]string{r.OriginNode, r.MsgID}
	if j.requests[r.key()] != nil || j.messages[msg] || j.owner.auditIDs[r.Audit.EventID] {
		return ErrRequestConflict
	}
	if persist {
		line, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if _, err := decodeRejection(line); err != nil {
			return fmt.Errorf("%w: unreplayable rejection", ErrInvalid)
		}
		if err := j.appendLine(append(line, '\n')); err != nil {
			return err
		}
	}
	j.owner.auditIDs[r.Audit.EventID] = true
	j.owner.pending = append(j.owner.pending, r.Audit)
	j.requests[r.key()] = r
	j.messages[msg] = true
	return nil
}

// Reject assigns the sequence and commits a terminal rejection. An exact
// retry preserves the original time and repairs the audit stream and checkpoint.
// The time parameter is reserved for retention.
func (s *Store) Reject(rec Rejection, now time.Time) (*Rejection, bool, error) {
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
	j := &s.rejections
	rec.Seq = j.seq + 1
	if err := rec.validate(); err != nil {
		return nil, false, err
	}
	if s.requests[rec.key()] != nil {
		return nil, false, ErrRequestConflict
	}
	old := j.requests[rec.key()]
	created := old == nil
	if created {
		if s.messages[[2]string{rec.OriginNode, rec.MsgID}] {
			return nil, false, ErrRequestConflict
		}
		old = rec.clone()
		if err := j.claim(old, true); err != nil {
			return nil, false, err
		}
	} else {
		rec.Seq, rec.At = old.Seq, old.At
		if *rec.Audit != *old.Audit {
			return nil, false, ErrRequestConflict
		}
		rec.Audit = old.Audit
		if rec != *old {
			return nil, false, ErrRequestConflict
		}
		s.pending = append(s.pending, old.Audit)
	}
	if err := s.syncPending(); err != nil {
		return nil, false, err
	}
	if j.cpSeq < j.seq {
		if err := j.writeCheckpoint(false); err != nil {
			return nil, false, err
		}
	}
	return old.clone(), created, nil
}

// LookupRejection returns a private copy of the original terminal rejection.
func (s *Store) LookupRejection(domain, originNode, requestID string) (*Rejection, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock()
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	r := s.rejections.requests[requestKey{domain, originNode, requestID}]
	if r == nil {
		return nil, false, nil
	}
	return r.clone(), true, nil
}
