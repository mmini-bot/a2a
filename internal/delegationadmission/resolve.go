package delegationadmission

import (
	"bytes"
	"encoding/json"

	"github.com/mmini-bot/a2a/internal/delegationexchange"
)

// ResolveQuery returns admitted with a private receipt, rejected for an exact
// terminal denial, conflict for reused identifiers, or unseen. It never returns
// unknown because no records are pruned and no unresolved transactions are
// tracked here. It neither authorizes requests nor signs responses.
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
	key := requestKey{q.Domain, q.From, q.RequestID}
	a, r := s.requests[key], s.rejections.requests[key]
	if a != nil && a.ReceiverNode == q.To && a.MsgID == q.MsgID && a.ActionDigest == q.ActionDigest && a.EnvelopeDigest == q.EnvelopeDigest {
		return delegationexchange.DecisionAdmitted, bytes.Clone(a.Receipt), nil
	}
	if r != nil && r.ReceiverNode == q.To && r.MsgID == q.MsgID && r.ActionDigest == q.ActionDigest && r.EnvelopeDigest == q.EnvelopeDigest {
		return delegationexchange.DecisionRejected, nil, nil
	}
	msg := [2]string{q.From, q.MsgID}
	if a != nil || r != nil || s.messages[msg] || s.rejections.messages[msg] {
		return delegationexchange.DecisionConflict, nil, nil
	}
	return delegationexchange.DecisionUnseen, nil, nil
}
