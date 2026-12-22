package delegationreceiver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/ids"
)

var (
	ErrRecord      = errors.New("invalid receiver admission record")
	envelopeDigest = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
)

type RecordRequest struct {
	EnvelopeDigest string
	// Receipt is the authenticated receipt object supplied by the daemon.
	Receipt    json.RawMessage
	AdmittedAt time.Time
	EventID    string
	Freshness  *FreshnessResult
}

// BuildAdmissionRecord constructs audit evidence without writing storage.
// Receipt signing, final revalidation and durable Admit remain caller steps.
func BuildAdmissionRecord(p *Prepared, req RecordRequest) (delegationadmission.Record, error) {
	var zero delegationadmission.Record
	if !p.enforcing() || req.Freshness == nil || req.Freshness.FreshnessClass != p.RequiredFreshness {
		return zero, fmt.Errorf("%w: preparation or freshness", ErrRecord)
	}
	if !envelopeDigest.MatchString(req.EnvelopeDigest) {
		return zero, fmt.Errorf("%w: envelope digest", ErrRecord)
	}
	if len(req.Receipt) > 64<<10 || !json.Valid(req.Receipt) || bytes.TrimSpace(req.Receipt)[0] != '{' {
		return zero, fmt.Errorf("%w: receipt", ErrRecord)
	}
	at := ids.Format(req.AdmittedAt.UTC())
	if _, err := canonicalTime(at); err != nil {
		return zero, fmt.Errorf("%w: admission time: %w", ErrRecord, err)
	}
	if req.EventID == "" {
		req.EventID = ids.UUIDv7()
	}
	c, a, q := p.Protected.Credential, p.Protected.Action, p.Protected.Proof
	ref, err := delegationaudit.CredentialReference(c.Domain, c.Issuer, c.ID)
	if err != nil {
		return zero, fmt.Errorf("%w: %w", ErrRecord, err)
	}
	event := &delegationaudit.Event{
		EventTime: at, EventID: req.EventID, ReceiverNode: c.AudienceNode,
		AuthenticatedNode: c.SubjectNode, AuthenticatedCaller: c.SubjectAgent, CallerKID: c.CallerKID,
		Issuer: c.Issuer, IssuerKID: c.IssuerKID, RepresentedAgent: c.RepresentedAgent, DestinationAgent: c.DestinationAgent,
		Operation: a.Operation, MessageKind: a.MessageKind, RequestID: c.RequestID, MsgID: q.MsgID,
		ActionDigest: p.ActionDigest, CredentialReference: ref, RuleID: p.Rule.RuleID,
		RosterSeq: c.RosterSeq, RosterDigest: c.RosterDigest, PolicySeq: c.PolicySeq, PolicyDigest: c.PolicyDigest,
		RevocationSequence: req.Freshness.RevocationSequence, FreshnessClass: p.RequiredFreshness,
		Decision: "admission", Reason: "admitted", VerificationStage: "commit",
	}
	if err := event.Validate(); err != nil {
		return zero, fmt.Errorf("%w: %w", ErrRecord, err)
	}
	return delegationadmission.Record{
		Domain: c.Domain, OriginNode: c.SubjectNode, ReceiverNode: c.AudienceNode, RequestID: c.RequestID,
		SubjectNode: c.SubjectNode, Agent: c.RepresentedAgent, Destination: c.DestinationAgent,
		CredentialID: c.ID, CredentialIssuer: c.Issuer, CredentialDigest: p.CredentialDigest, CredentialNotAfter: c.NotAfter,
		ProofID: q.ProofID, CallerKey: q.CallerKID, MsgID: q.MsgID, From: c.SubjectNode, IdempotencyKey: q.IdempotencyKey,
		ActionDigest: p.ActionDigest, EnvelopeDigest: req.EnvelopeDigest,
		Heads:   delegationadmission.Heads{RosterSeq: c.RosterSeq, RosterDigest: c.RosterDigest, PolicySeq: c.PolicySeq, PolicyDigest: c.PolicyDigest},
		Receipt: bytes.Clone(req.Receipt), AdmittedAt: at, Audit: event,
	}, nil
}
