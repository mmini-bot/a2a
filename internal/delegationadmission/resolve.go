package delegationadmission

import (
	"bytes"
	"encoding/json"

	"github.com/mmini-bot/a2a/internal/delegationexchange"
)

// ResolveQuery answers an admission query from the durable admission state
// (design section 4.9): it never signs the response and never decides
// authorization. It returns one of the delegationexchange decisions
// DecisionAdmitted, DecisionConflict or DecisionUnseen, and the original
// signed receipt object only for admitted (nil otherwise).
// The store never prunes admissions and records no terminal rejections,
// so ResolveQuery never returns DecisionUnknown or DecisionRejected.
func (s *Store) ResolveQuery(q *delegationexchange.AdmissionQuery) (decision string, receipt json.RawMessage, err error) {
	if s == nil || q == nil {
		return "", nil, ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock()
	if err != nil {
		return "", nil, err
	}
	defer unlock()

	if _, err := q.Digest(); err != nil {
		return "", nil, err
	}
	if r := s.requests[requestKey{q.Domain, q.From, q.RequestID}]; r != nil {
		if r.ReceiverNode == q.To && r.MsgID == q.MsgID &&
			r.ActionDigest == q.ActionDigest && r.EnvelopeDigest == q.EnvelopeDigest {
			return delegationexchange.DecisionAdmitted, bytes.Clone(r.Receipt), nil
		}
		return delegationexchange.DecisionConflict, nil, nil
	}
	if s.messages[[2]string{q.From, q.MsgID}] {
		return delegationexchange.DecisionConflict, nil, nil
	}
	return delegationexchange.DecisionUnseen, nil, nil
}
