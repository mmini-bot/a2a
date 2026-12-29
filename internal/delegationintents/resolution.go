package delegationintents

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationattestation"
	"github.com/mmini-bot/a2a/internal/ids"
)

// AttestRequest builds and signs the S admission attestation request for an
// admission_unresolved intent (8.5 step 1) and records its digest.
func (m *Manager) AttestRequest(requestID string) (raw []byte, digest string, err error) {
	cur, err := m.journal.Intent(requestID)
	if err != nil {
		return nil, "", err
	}
	if cur == nil {
		return nil, "", refusal(RefusalInvalid, "unknown request id")
	}
	if cur.State != StateAdmissionUnresolved {
		return nil, "", &RefusalError{Code: RefusalInvalid,
			Message: fmt.Sprintf("intent is %s; attestation requires admission_unresolved", cur.State)}
	}
	var rowLock func()
	if cur.MsgID != "" {
		l := m.rowLock(cur.MsgID)
		l.Lock()
		rowLock = l.Unlock
		defer rowLock()
	}
	m.intentMu.Lock()
	defer m.intentMu.Unlock()
	cur, err = m.journal.Intent(requestID)
	if err != nil {
		return nil, "", err
	}
	if cur == nil || cur.State != StateAdmissionUnresolved {
		return nil, "", refusal(RefusalInvalid, "intent state changed")
	}
	row, ok := m.durableRowLocked(cur.MsgID)
	if !ok || row == nil || row.Protected == nil || len(row.Protected.CredentialRaw) == 0 {
		return nil, "", refusal(RefusalInvalid, "row does not hold the issuer-signed credential")
	}
	credRaw := append(json.RawMessage(nil), row.Protected.CredentialRaw...)
	cred, err := credential.ParseV2(credRaw)
	if err != nil {
		return nil, "", refusal(RefusalInvalid, "row credential is invalid")
	}
	if cred.ID != cur.CredentialID || cred.SubjectNode != cur.SubjectNode ||
		cred.AudienceNode != cur.AudienceNode || cred.RuleID != cur.RuleID ||
		cred.RequestID != cur.RequestID || cred.Domain != cur.Domain ||
		cred.ActionDigest != cur.ActionDigest {
		return nil, "", refusal(RefusalInvalid, "row credential does not match the intent")
	}
	req := &delegationattestation.Request{
		V: delegationattestation.Version, Type: delegationattestation.RequestType,
		Domain: cur.Domain, SubjectNode: cur.SubjectNode, AudienceNode: cur.AudienceNode,
		RequestID: cur.RequestID, MsgID: cur.MsgID, RuleID: cur.RuleID,
		ActionDigest: cur.ActionDigest, Nonce: ids.Random(32), Credential: credRaw,
	}
	raw, err = delegationattestation.SignRequest(req, m.nodeKey)
	if err != nil {
		return nil, "", refusal(RefusalInvalid, "attestation request: %v", err)
	}
	digest = delegationattestation.ReceiptDigest(raw)
	p := attestRequestPayload{
		V: 1, RequestID: cur.RequestID, Attempt: cur.Attempt,
		State: StateAdmissionUnresolved, RequestDigest: digest,
	}
	if _, err := m.journal.Append(KindAttestRequest, p); err != nil {
		return nil, "", err
	}
	return raw, digest, nil
}

func (m *Manager) policyDigestAt(seq uint64) (string, bool) {
	if m.policyAt != nil {
		return m.policyAt(seq)
	}
	if m.policy != nil && uint64(m.policy.Seq) == seq {
		d, err := m.policy.Digest()
		if err == nil {
			return d, true
		}
	}
	return "", false
}

// ResolveAttestation verifies a receiver attestation against the local request
// and appends the resolution or evidence (8.5 step 6).
func (m *Manager) ResolveAttestation(requestID string, raw []byte, reason string) (*Intent, error) {
	if !delegationadminaudit.ValidReason(reason) {
		return nil, refusal(RefusalInvalid, "--reason must match [a-z0-9_]{1,64}")
	}
	cur, err := m.journal.Intent(requestID)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, refusal(RefusalInvalid, "unknown request id")
	}
	var rowUnlock func()
	if cur.MsgID != "" {
		l := m.rowLock(cur.MsgID)
		l.Lock()
		rowUnlock = l.Unlock
		defer rowUnlock()
	}
	m.intentMu.Lock()
	defer m.intentMu.Unlock()
	cur, err = m.journal.Intent(requestID)
	if err != nil || cur == nil {
		if err != nil {
			return nil, err
		}
		return nil, refusal(RefusalInvalid, "unknown request id")
	}
	if cur.AttestationRequestDigest == "" {
		return nil, refusal(RefusalAttestationMismatch, "no attestation request is recorded for this intent")
	}
	if cur.State != StateAdmissionUnresolved && cur.State != StateConflict && !IsFinalState(cur.State) {
		return nil, &RefusalError{Code: RefusalInvalid,
			Message: fmt.Sprintf("intent is %s and cannot be resolved", cur.State)}
	}
	row, _ := m.durableRowLocked(cur.MsgID)
	var credPolicySeq uint64
	var receiptDigests []string
	if row != nil {
		if row.Protected != nil {
			credPolicySeq = row.Protected.PolicySeq
		}
		for _, rawR := range append(append([]json.RawMessage(nil), row.Receipts...), row.Evidence...) {
			receiptDigests = append(receiptDigests, ReceiptDigest(rawR))
		}
	}
	if credPolicySeq == 0 {
		return nil, refusal(RefusalAttestationMismatch, "the credential policy sequence is unavailable")
	}
	now, err := m.Now()
	if err != nil {
		return nil, err
	}
	exp := delegationattestation.Expected{
		Domain: cur.Domain, SubjectNode: cur.SubjectNode, AudienceNode: cur.AudienceNode,
		RequestID: cur.RequestID, MsgID: cur.MsgID, RuleID: cur.RuleID,
		ActionDigest: cur.ActionDigest, RequestDigest: cur.AttestationRequestDigest,
		CredentialID: cur.CredentialID, CredentialIssuer: cur.Issuer,
		CredentialDigest: cur.CredentialDigest, CredentialNotAfter: cur.CredentialNotAfter,
		CredentialPolicySeq: credPolicySeq, PolicyDigestAt: m.policyDigestAt,
		ReceiptDigests: receiptDigests, Now: now,
	}
	att, err := delegationattestation.VerifyAttestation(raw, m.roster, exp)
	if err != nil {
		return nil, refusal(RefusalAttestationMismatch, "attestation mismatch: %v", err)
	}
	attDigest := delegationattestation.ReceiptDigest(raw)
	eventTime := ids.Format(now)
	resDetail := attDigest
	publish := func() error { return m.publishAuditEventsLocked(requestID) }
	// An attestation whose digest is already named in the journal is
	// already-reviewed evidence (design 8.4): suppress it exactly like a
	// duplicate receipt so replaying an inconsistent attestation after
	// conflict closure (or restart) never reopens a conflict.
	if cur.Named[attDigest] {
		if err := publish(); err != nil {
			return nil, err
		}
		return m.journal.Intent(requestID)
	}
	switch cur.State {
	case StateAdmissionUnresolved:
		switch att.Result {
		case "admitted":
			p := attestationStatePayload{
				V: 1, RequestID: cur.RequestID, Attempt: cur.Attempt, State: StateAccepted,
				AttestationDigest: attDigest, AttestationResult: "admitted",
				Reason: reason, ResolutionAction: "resolve", DetailDigest: resDetail, EventTime: eventTime,
			}
			if _, err := m.journal.Append(KindAccepted, p); err != nil {
				return nil, err
			}
		case "not_admitted":
			p := attestationStatePayload{
				V: 1, RequestID: cur.RequestID, Attempt: cur.Attempt, State: StateResolvedNotAdmitted,
				AttestationDigest: attDigest, AttestationResult: "not_admitted",
				Reason: reason, ResolutionAction: "resolve", DetailDigest: resDetail, EventTime: eventTime,
			}
			if _, err := m.journal.Append(KindResolved, p); err != nil {
				return nil, err
			}
		case "inconsistent":
			body := ConflictBody{RequestID: cur.RequestID, Digest: attDigest,
				PriorState: cur.State, EventTime: eventTime}
			payload, err := buildConflictPayloadWithResolution(cur.RequestID, cur.Attempt, body,
				m.nodeID, m.nodeKey, reason, "resolve", resDetail, eventTime)
			if err != nil {
				return nil, err
			}
			if _, err := m.journal.Append(KindConflict, payload); err != nil {
				return nil, err
			}
		}
	case StateConflict:
		p := evidencePayload{
			V: 1, RequestID: cur.RequestID, Attempt: cur.Attempt, State: StateConflict,
			Digest: attDigest, EvidenceKind: "attestation", Result: att.Result,
			Reason: reason, ResolutionAction: "resolve", DetailDigest: resDetail, EventTime: eventTime,
		}
		if _, err := m.journal.Append(KindEvidence, p); err != nil {
			return nil, err
		}
	default:
		b := evidenceBase{State: cur.State, Anchor: cur.ReceiptDigest, Via: cur.AcceptedVia, Attestation: cur.AttestationResult}
		baseState := cur.State
		if cur.State == StateConflictClosed {
			b = evidenceBase{State: cur.ConflictBaseState, Anchor: cur.ConflictBaseAnchor,
				Via: cur.ConflictBaseVia, Attestation: cur.ConflictBaseAttest}
		}
		if classifyFinalEvidence(b, "attestation", att.Result, attDigest) == "conflict" {
			body := ConflictBody{RequestID: cur.RequestID, Digest: attDigest, PriorState: baseState, EventTime: eventTime}
			payload, err := buildConflictPayloadWithResolution(cur.RequestID, cur.Attempt, body,
				m.nodeID, m.nodeKey, reason, "resolve", resDetail, eventTime)
			if err != nil {
				return nil, err
			}
			if _, err := m.journal.Append(KindConflict, payload); err != nil {
				return nil, err
			}
		} else {
			p := evidencePayload{
				V: 1, RequestID: cur.RequestID, Attempt: cur.Attempt, State: cur.State,
				Digest: attDigest, EvidenceKind: "attestation", Result: att.Result,
				Reason: reason, ResolutionAction: "resolve", DetailDigest: resDetail, EventTime: eventTime,
			}
			if _, err := m.journal.Append(KindEvidence, p); err != nil {
				return nil, err
			}
		}
	}
	if err := publish(); err != nil {
		return nil, err
	}
	return m.journal.Intent(requestID)
}

// CloseConflict first runs E and refuses conflict_publication_pending without
// the conflict event published, then appends conflict_closed (8.4).
func (m *Manager) CloseConflict(requestID, reason string) (*Intent, error) {
	if !delegationadminaudit.ValidReason(reason) {
		return nil, refusal(RefusalInvalid, "--reason must match [a-z0-9_]{1,64}")
	}
	cur, err := m.journal.Intent(requestID)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, refusal(RefusalInvalid, "unknown request id")
	}
	if cur.State == StateConflictClosed {
		return cur, nil
	}
	if cur.State != StateConflict {
		return nil, &RefusalError{Code: RefusalInvalid,
			Message: fmt.Sprintf("intent is %s, not conflict", cur.State)}
	}
	// Run E first; it publishes every conflict entry's event from its bytes.
	// Conflicting event bytes remain an integrity failure; any other inability
	// to publish is a pending publication gate.
	if _, err := m.ReconcileEvidence(); err != nil {
		if errors.Is(err, ErrConflict) {
			return nil, err
		}
		return nil, &RefusalError{Code: RefusalConflictPublication,
			Message: "conflict event publication is pending"}
	}
	var rowUnlock func()
	if cur.MsgID != "" {
		l := m.rowLock(cur.MsgID)
		l.Lock()
		rowUnlock = l.Unlock
		defer rowUnlock()
	}
	m.intentMu.Lock()
	defer m.intentMu.Unlock()
	cur, err = m.journal.Intent(requestID)
	if err != nil || cur == nil {
		if err != nil {
			return nil, err
		}
		return nil, refusal(RefusalInvalid, "unknown request id")
	}
	if cur.State == StateConflictClosed {
		return cur, nil
	}
	if cur.State != StateConflict {
		return nil, &RefusalError{Code: RefusalInvalid,
			Message: fmt.Sprintf("intent is %s, not conflict", cur.State)}
	}
	published, err := m.conflictEventsPublished(cur)
	if err != nil {
		return nil, err
	}
	if !published {
		return nil, &RefusalError{Code: RefusalConflictPublication,
			Message: "conflict event publication is pending"}
	}
	eventTime := ids.Format(m.eventTime())
	detail := resolutionDetailDigest("close_conflict", requestID, cur.Attempt, eventTime)
	p := resolutionPayload{
		V: 1, RequestID: requestID, Attempt: cur.Attempt, State: StateConflictClosed,
		Reason: reason, ResolutionAction: "close_conflict", DetailDigest: detail, EventTime: eventTime,
	}
	if _, err := m.journal.Append(KindConflictClose, p); err != nil {
		return nil, err
	}
	if err := m.publishResolutionEventsLocked(requestID); err != nil {
		return nil, err
	}
	return m.journal.Intent(requestID)
}
