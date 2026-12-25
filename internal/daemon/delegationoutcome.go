package daemon

import (
	"errors"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/ids"
)

// delegationOutcomeEvent copies the verified decision evidence of a historical
// request into a new structured audit event.
func delegationOutcomeEvent(source *delegationaudit.Event, at time.Time, decision, reason, stage string) (*delegationaudit.Event, error) {
	if source == nil || at.IsZero() || decision == "" || reason == "" || stage == "" {
		return nil, errors.New("invalid delegation outcome input")
	}
	event := *source
	event.EventID = ids.UUIDv7()
	event.EventTime = ids.Format(at.UTC())
	event.Decision = decision
	event.Reason = reason
	event.VerificationStage = stage
	if err := event.Validate(); err != nil {
		return nil, err
	}
	return &event, nil
}

// recordDelegationOutcome durably records a retry, recovery, or redelivery
// decision. The audit event is committed to the admission store's outcome
// journal and audit stream; failure must prevent returning a protected answer.
func (n *Node) recordDelegationOutcome(base delegationadmission.Outcome, source *delegationaudit.Event,
	at time.Time, decision, reason, stage string) error {
	if n == nil || n.delegationAdmission == nil {
		return ErrDelegationReceiverUnavailable
	}
	event, err := delegationOutcomeEvent(source, at, decision, reason, stage)
	if err != nil {
		return err
	}
	base.Decision, base.Reason, base.At, base.Audit = decision, reason, ids.Format(at.UTC()), event
	_, _, err = n.delegationAdmission.RecordOutcome(base, at)
	return err
}

// recordDelegationRedelivery records historical decision recovery for an exact
// committed redelivery without consuming authorization again.
func (n *Node) recordDelegationRedelivery(rec *delegationadmission.Record, at time.Time) error {
	if rec == nil || rec.Audit == nil {
		return errors.New("invalid delegation redelivery record")
	}
	base := delegationadmission.Outcome{
		Domain: rec.Domain, OriginNode: rec.OriginNode, ReceiverNode: rec.ReceiverNode,
		RequestID: rec.RequestID, MsgID: rec.MsgID, ActionDigest: rec.ActionDigest,
		EnvelopeDigest: rec.EnvelopeDigest,
	}
	return n.recordDelegationOutcome(base, rec.Audit, at, "redelivery", "exact_redelivery", "redelivery")
}
