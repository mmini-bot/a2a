package delegationpayload

import (
	"fmt"

	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/identity"
)

type EnvelopeBinding struct {
	MsgID, From, FromAgent, To, ToAgent, IdempotencyKey, CreatedAt, Deadline string
	RosterSeq                                                                uint64
	InReplyTo, CorrelationID                                                 *string
}

// CheckEnvelope binds a parsed payload to authenticated transport fields.
func CheckEnvelope(p *Protected, env EnvelopeBinding) error {
	if p == nil || p.Action == nil || p.Proof == nil || p.Credential == nil {
		return ErrInvalid
	}
	created, ok := timestamp(env.CreatedAt)
	deadline, valid := timestamp(env.Deadline)
	if !ok || !valid || !created.Before(deadline) || !uuid(env.MsgID) || !uuid(env.IdempotencyKey) || env.MsgID == env.IdempotencyKey ||
		!identity.ValidNodeID(env.From) || !identity.ValidNodeID(env.To) || !identity.ValidAgentName(env.FromAgent) || !identity.ValidAgentName(env.ToAgent) || env.RosterSeq == 0 {
		return ErrInvalid
	}
	a, c, q := p.Action, p.Credential, p.Proof
	if env.MsgID != q.MsgID || env.From != c.SubjectNode || env.FromAgent != c.RepresentedAgent ||
		env.To != c.AudienceNode || env.To != c.DestinationNode || env.To != a.DestinationNode ||
		env.ToAgent != c.DestinationAgent || env.ToAgent != a.DestinationAgent ||
		env.IdempotencyKey != c.RequestID || env.CreatedAt != q.CreatedAt || env.Deadline != q.Deadline || env.RosterSeq != c.RosterSeq {
		return ErrBinding
	}
	if a.Parameters.Schema != "reply" {
		if env.InReplyTo != nil || env.CorrelationID != nil {
			return ErrBinding
		}
		return nil
	}
	if env.InReplyTo == nil || *env.InReplyTo != a.Parameters.InReplyTo {
		return ErrBinding
	}
	if a.Parameters.CorrelationID == nil || *a.Parameters.CorrelationID == "" {
		if env.CorrelationID != nil {
			return ErrBinding
		}
	} else if env.CorrelationID == nil || *env.CorrelationID != *a.Parameters.CorrelationID {
		return ErrBinding
	}
	return nil
}

// CheckTime preserves both ErrTime and the delegationclock cause for errors.Is.
func CheckTime(p *Protected, t delegationclock.TrustedTime) error {
	if p == nil || p.Credential == nil || p.Proof == nil {
		return ErrTime
	}
	c, q := p.Credential, p.Proof
	issued, issuedOK := timestamp(c.IssuedAt)
	start, startOK := timestamp(c.NotBefore)
	end, endOK := timestamp(c.NotAfter)
	created, createdOK := timestamp(q.CreatedAt)
	deadline, deadlineOK := timestamp(q.Deadline)
	if !issuedOK || !startOK || !endOK || !createdOK || !deadlineOK {
		return fmt.Errorf("%w: %w", ErrTime, delegationclock.ErrInvalid)
	}
	if err := t.CheckCredentialWindow(issued, start, end); err != nil {
		return fmt.Errorf("%w: %w", ErrTime, err)
	}
	if err := t.CheckProof(created, deadline, start, end); err != nil {
		return fmt.Errorf("%w: %w", ErrTime, err)
	}
	return nil
}
