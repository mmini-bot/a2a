package delegationintents

import (
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/ids"
)

// Refusal codes for send exclusions and request conflicts (design 8.2).
const (
	RefusalSuperseded             = "superseded"
	RefusalPriorAttemptUnresolved = "prior_attempt_unresolved"
	RefusalRequestConflict        = "request_conflict"
	RefusalNotRetryable           = "not_retryable"
	RefusalStateConflict          = "request_conflict"
	RefusalAttestationMismatch    = "attestation_mismatch"
	RefusalConflictPublication    = "conflict_publication_pending"
	RefusalAbandonWindow          = "abandon_window"
	RefusalInvalid                = "invalid"
)

// RefusalError carries a stable refusal code and optional newer request id.
type RefusalError struct {
	Code    string
	Message string
	Newer   string
}

func (e *RefusalError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Code + ": " + e.Message
	}
	return e.Code
}

// RefusalCode returns the stable code.
func (e *RefusalError) RefusalCode() string {
	if e == nil {
		return ""
	}
	return e.Code
}

func refusal(code, format string, args ...any) *RefusalError {
	return &RefusalError{Code: code, Message: fmt.Sprintf(format, args...)}
}

// BindingsOfIntent returns the immutable bindings of an intent.
func BindingsOfIntent(i *Intent) Bindings {
	if i == nil {
		return Bindings{}
	}
	return Bindings{
		RequestID: i.RequestID, ActionDigest: i.ActionDigest, Domain: i.Domain, RuleID: i.RuleID,
		Issuer: i.Issuer, SubjectNode: i.SubjectNode, SubjectAgent: i.SubjectAgent,
		RepresentedAgent: i.RepresentedAgent, AudienceNode: i.AudienceNode,
		DestinationAgent: i.DestinationAgent, Operation: i.Operation,
		MessageKind: i.MessageKind, Peer: i.Peer, FromAgent: i.FromAgent,
		ToAgent: i.ToAgent, LogicalDigest: i.LogicalDigest, PayloadHash: i.PayloadHash,
		MaxLifetimeSeconds: i.MaxLifetimeSeconds,
	}
}

// BindingsConflict reports the 409 request_conflict field differences of 8.2
// step 3. PayloadHash is never compared.
func BindingsConflict(existing *Intent, b Bindings) bool {
	if existing == nil {
		return false
	}
	return existing.ActionDigest != b.ActionDigest || existing.RuleID != b.RuleID ||
		existing.Issuer != b.Issuer || existing.SubjectAgent != b.SubjectAgent ||
		existing.Operation != b.Operation || existing.MessageKind != b.MessageKind ||
		existing.Peer != b.Peer || existing.FromAgent != b.FromAgent ||
		existing.ToAgent != b.ToAgent
}

// CheckExclusion enforces 8.2 step 4 in order: a retry is superseded unless it
// is the most recent intent with digest L; then any attempt is refused
// prior_attempt_unresolved when another intent with L is non-final/conflict.
func (m *Manager) CheckExclusion(requestID, logical string, retry bool) error {
	m.intentMu.Lock()
	defer m.intentMu.Unlock()
	all, err := m.journal.IntentsByLogical(logical)
	if err != nil {
		return err
	}
	if len(all) == 0 {
		return nil
	}
	var latest *Intent
	for _, i := range all {
		if latest == nil || i.FirstSeq > latest.FirstSeq || (i.FirstSeq == latest.FirstSeq && i.RequestID > latest.RequestID) {
			latest = i
		}
	}
	if retry && latest != nil && latest.RequestID != requestID {
		return &RefusalError{Code: RefusalSuperseded, Newer: latest.RequestID,
			Message: fmt.Sprintf("request %s superseded by newer request %s", requestID, latest.RequestID)}
	}
	for _, i := range all {
		if i.RequestID == requestID {
			continue
		}
		if i.State == StateConflict || !IsFinalState(i.State) {
			return refusal(RefusalPriorAttemptUnresolved,
				"another intent for this logical operation is unresolved (%s)", i.RequestID)
		}
	}
	return nil
}

// StartNew appends the attempt-1 preparing entry (8.2 step 5).
func (m *Manager) StartNew(b Bindings, msgID string, deadline time.Time) (string, error) {
	m.intentMu.Lock()
	defer m.intentMu.Unlock()
	if cur, err := m.journal.Intent(b.RequestID); err != nil {
		return "", err
	} else if cur != nil {
		return "", fmt.Errorf("%w: intent already exists", ErrInvalid)
	}
	if err := validateRequestID(b.RequestID); err != nil {
		return "", err
	}
	p := preparePayload{
		V: 1, RequestID: b.RequestID, Attempt: 1, State: StatePreparing,
		ActionDigest: b.ActionDigest, Domain: b.Domain, RuleID: b.RuleID, Issuer: b.Issuer,
		SubjectNode: b.SubjectNode, SubjectAgent: b.SubjectAgent, RepresentedAgent: b.RepresentedAgent,
		AudienceNode: b.AudienceNode, DestinationAgent: b.DestinationAgent,
		Operation: b.Operation, MessageKind: b.MessageKind, Peer: b.Peer,
		FromAgent: b.FromAgent, ToAgent: b.ToAgent, MsgID: msgID,
		LogicalDigest: b.LogicalDigest, Deadline: ids.Format(deadline),
		PayloadHash: b.PayloadHash, MaxLifetimeSeconds: b.MaxLifetimeSeconds,
	}
	if _, err := m.journal.Append(KindPreparing, p); err != nil {
		return "", err
	}
	return m.lastEntryDigest()
}

// StartRetry appends a retry entry entering preparing at attempt n+1 (8.2
// step 5), persisting the new attempt's delivery deadline and max lifetime.
func (m *Manager) StartRetry(requestID, reason string, deadline time.Time, maxLifetime int) (int, string, error) {
	m.intentMu.Lock()
	defer m.intentMu.Unlock()
	cur, err := m.journal.Intent(requestID)
	if err != nil {
		return 0, "", err
	}
	if cur == nil {
		return 0, "", refusal(RefusalInvalid, "unknown request id %s", requestID)
	}
	if !IsRetryable(cur.State) {
		return 0, "", &RefusalError{Code: RefusalNotRetryable, Message: fmt.Sprintf("intent %s is %s and cannot be retried", requestID, cur.State)}
	}
	if reason == "" {
		reason = "retry"
	}
	prev := cur.LastEntry
	p := retryPayload{
		V: 1, RequestID: requestID, Attempt: cur.Attempt + 1, State: StatePreparing,
		Reason: reason, PreviousEntry: prev,
		Deadline: ids.Format(deadline), MaxLifetimeSeconds: maxLifetime,
	}
	if _, err := m.journal.Append(KindRetry, p); err != nil {
		return 0, "", err
	}
	digest, err := m.lastEntryDigest()
	return cur.Attempt + 1, digest, err
}

// RecordRequested appends the requested entry before the issue request is
// sent (8.2 step 6).
func (m *Manager) RecordRequested(requestID string, attempt int, challengeID, challengeDigest string, notAfter time.Time, issueRequestDigest string) error {
	m.intentMu.Lock()
	defer m.intentMu.Unlock()
	cur, err := m.journal.Intent(requestID)
	if err != nil {
		return err
	}
	if cur == nil || cur.Attempt != attempt || cur.State != StatePreparing {
		return fmt.Errorf("%w: requested transition from %v", ErrInvalid, cur)
	}
	p := requestedPayload{
		V: 1, RequestID: requestID, Attempt: attempt, State: StateRequested,
		ChallengeID: challengeID, ChallengeDigest: challengeDigest,
		ChallengeNotAfter: ids.Format(notAfter), IssueRequestDigest: issueRequestDigest,
	}
	_, err = m.journal.Append(KindRequested, p)
	return err
}

func (m *Manager) simpleTransition(requestID string, attempt int, kind, state, reason string, from ...string) error {
	m.intentMu.Lock()
	defer m.intentMu.Unlock()
	return m.simpleTransitionLocked(requestID, attempt, kind, state, reason, from...)
}

func (m *Manager) simpleTransitionLocked(requestID string, attempt int, kind, state, reason string, from ...string) error {
	cur, err := m.journal.Intent(requestID)
	if err != nil {
		return err
	}
	if cur == nil || cur.Attempt != attempt {
		return fmt.Errorf("%w: %s transition", ErrInvalid, kind)
	}
	if cur.State == state && kind != KindQueued {
		return nil
	}
	ok := false
	for _, f := range from {
		if cur.State == f {
			ok = true
			break
		}
	}
	if !ok {
		return fmt.Errorf("%w: %s transition from %s", ErrInvalid, kind, cur.State)
	}
	p := simplePayload{V: 1, RequestID: requestID, Attempt: attempt, State: state, Reason: reason}
	_, err = m.journal.Append(kind, p)
	return err
}

// RecordRefused appends a refused entry.
func (m *Manager) RecordRefused(requestID string, attempt int, reason string) error {
	return m.simpleTransition(requestID, attempt, KindRefused, StateRefused, reason, StatePreparing, StateRequested)
}

// RecordNotSent appends a not_sent entry. A proven pre-dispatch failure may
// follow requested (design 8.4); a crash after requested remains unknown.
func (m *Manager) RecordNotSent(requestID string, attempt int, reason string) error {
	return m.simpleTransition(requestID, attempt, KindNotSent, StateNotSent, reason, StatePreparing, StateRequested)
}

// RecordIssuanceUnknown appends an issuance_outcome_unknown entry.
func (m *Manager) RecordIssuanceUnknown(requestID string, attempt int, reason string) error {
	return m.simpleTransition(requestID, attempt, KindUnknown, StateIssuanceOutcomeUnknown, reason, StateRequested)
}

func (m *Manager) recordIssuanceUnknownLocked(requestID string, attempt int, reason string) error {
	return m.simpleTransitionLocked(requestID, attempt, KindUnknown, StateIssuanceOutcomeUnknown, reason, StateRequested)
}

func (m *Manager) recordNotSentLocked(requestID string, attempt int, reason string) error {
	return m.simpleTransitionLocked(requestID, attempt, KindNotSent, StateNotSent, reason, StatePreparing, StateRequested)
}

// RecordQueued appends the queued entry after PutOutDurable (8.2 step 7).
func (m *Manager) RecordQueued(requestID string, attempt int, credentialID, credentialDigest string, notAfter time.Time) error {
	m.intentMu.Lock()
	defer m.intentMu.Unlock()
	return m.recordQueuedLocked(requestID, attempt, credentialID, credentialDigest, notAfter)
}

func (m *Manager) recordQueuedLocked(requestID string, attempt int, credentialID, credentialDigest string, notAfter time.Time) error {
	cur, err := m.journal.Intent(requestID)
	if err != nil {
		return err
	}
	if cur == nil || cur.Attempt != attempt {
		return fmt.Errorf("%w: queued transition", ErrInvalid)
	}
	if cur.State == StateQueued && cur.CredentialID == credentialID {
		return nil
	}
	if cur.State != StatePreparing && cur.State != StateRequested && cur.State != StateIssuanceOutcomeUnknown {
		return fmt.Errorf("%w: queued transition from %s", ErrInvalid, cur.State)
	}
	effective, perr := ids.Parse(cur.Deadline)
	if perr != nil {
		return fmt.Errorf("%w: deadline", ErrInvalid)
	}
	if notAfter.Before(effective) {
		effective = notAfter
	}
	p := queuedPayload{
		V: 1, RequestID: requestID, Attempt: attempt, State: StateQueued,
		CredentialID: credentialID, CredentialDigest: credentialDigest,
		CredentialNotAfter: ids.Format(notAfter), Deadline: ids.Format(effective),
	}
	_, err = m.journal.Append(KindQueued, p)
	return err
}

func receiptStateTransitionLocked(m *Manager, cur *Intent, state, digest string) error {
	if cur.State != StateQueued && cur.State != StateAdmissionUnresolved {
		return fmt.Errorf("%w: receipt transition from %s", ErrInvalid, cur.State)
	}
	kind := KindAccepted
	switch state {
	case StateRejected:
		kind = KindRejected
	case StateUndeliverable:
		kind = KindUndeliverable
	}
	p := receiptStatePayload{V: 1, RequestID: cur.RequestID, Attempt: cur.Attempt, State: state, ReceiptDigest: digest}
	_, err := m.journal.Append(kind, p)
	return err
}

func attestationTransitionLocked(m *Manager, cur *Intent, result, attestationDigest string) error {
	if cur == nil {
		return fmt.Errorf("%w: unknown intent", ErrInvalid)
	}
	switch result {
	case "admitted":
		if cur.State != StateAdmissionUnresolved {
			return fmt.Errorf("%w: admitted transition from %s", ErrInvalid, cur.State)
		}
		p := attestationStatePayload{V: 1, RequestID: cur.RequestID, Attempt: cur.Attempt,
			State: StateAccepted, AttestationDigest: attestationDigest, AttestationResult: "admitted"}
		_, err := m.journal.Append(KindAccepted, p)
		return err
	case "not_admitted":
		if cur.State != StateAdmissionUnresolved {
			return fmt.Errorf("%w: not_admitted transition from %s", ErrInvalid, cur.State)
		}
		p := attestationStatePayload{V: 1, RequestID: cur.RequestID, Attempt: cur.Attempt,
			State: StateResolvedNotAdmitted, AttestationDigest: attestationDigest, AttestationResult: "not_admitted"}
		_, err := m.journal.Append(KindResolved, p)
		return err
	case "inconsistent":
		return m.appendConflictLocked(cur, attestationDigest, "attestation", "inconsistent")
	default:
		return fmt.Errorf("%w: unknown attestation result", ErrInvalid)
	}
}

func (m *Manager) appendEvidenceLocked(cur *Intent, state, digest, kind, result string) error {
	p := evidencePayload{V: 1, RequestID: cur.RequestID, Attempt: cur.Attempt, State: state,
		Digest: digest, EvidenceKind: kind, Result: result}
	_, err := m.journal.Append(KindEvidence, p)
	return err
}

func (m *Manager) appendConflictLocked(cur *Intent, digest, kind, result string) error {
	now, err := m.Now()
	if err != nil {
		return err
	}
	eventTime := ids.Format(now)
	body := ConflictBody{RequestID: cur.RequestID, Digest: digest, PriorState: cur.State, EventTime: eventTime}
	payload, err := buildConflictPayload(cur.RequestID, cur.Attempt, body, m.nodeID, m.nodeKey)
	if err != nil {
		return err
	}
	if _, err := m.journal.Append(KindConflict, payload); err != nil {
		return err
	}
	if err := m.publishConflictEventsLocked(cur.RequestID); err != nil {
		return err
	}
	return nil
}

type evidenceBase struct {
	State       string
	Anchor      string
	Via         string
	Attestation string
}

func classifyFinalEvidence(b evidenceBase, kind, result, digest string) string {
	const (
		evidence = "evidence"
		conflict = "conflict"
	)
	if kind == "attestation" {
		if result == "inconsistent" {
			return conflict
		}
		if result == "admitted" {
			switch b.State {
			case StateAccepted:
				return evidence
			case StateResolvedNotAdmitted, StateAbandoned, StateRejected, StateUndeliverable, StateNotSent, StateRefused:
				return conflict
			}
			return evidence
		}
		if result == "not_admitted" {
			switch b.State {
			case StateResolvedNotAdmitted, StateAbandoned, StateRejected, StateUndeliverable, StateNotSent, StateRefused:
				return evidence
			case StateAccepted:
				return conflict
			}
			return evidence
		}
		return conflict
	}
	// Receipts.
	if result == "accepted" {
		switch b.State {
		case StateAccepted:
			if b.Via == "attestation" && b.Anchor == "" {
				return evidence
			}
			if b.Anchor != "" && digest != b.Anchor {
				return conflict
			}
			return evidence
		case StateResolvedNotAdmitted, StateAbandoned, StateRejected, StateUndeliverable, StateNotSent, StateRefused:
			return conflict
		}
		return evidence
	}
	// Rejected or undeliverable receipts.
	switch b.State {
	case StateResolvedNotAdmitted:
		return evidence
	case StateAccepted:
		if b.Via == "attestation" {
			return conflict
		}
		if b.Anchor != "" && digest != b.Anchor {
			return conflict
		}
		return conflict
	case StateRejected, StateUndeliverable:
		if b.Anchor != "" && digest != b.Anchor {
			return conflict
		}
		return evidence
	case StateAbandoned:
		return evidence
	case StateNotSent, StateRefused:
		return conflict
	}
	return evidence
}

// applyEvidenceLocked classifies and records one new evidence digest under
// the intent lock. It returns whether the journal changed.
func (m *Manager) applyEvidenceLocked(requestID, digest, kind, result string, now time.Time) (bool, error) {
	cur, err := m.journal.Intent(requestID)
	if err != nil {
		return false, err
	}
	if cur == nil {
		return false, nil
	}
	if cur.Named[digest] {
		return false, nil // duplicates change nothing
	}
	if cur.State == StateConflict {
		if err := m.appendEvidenceLocked(cur, StateConflict, digest, kind, result); err != nil {
			return false, err
		}
		return true, nil
	}
	if cur.State == StateConflictClosed {
		b := evidenceBase{State: cur.ConflictBaseState, Anchor: cur.ConflictBaseAnchor,
			Via: cur.ConflictBaseVia, Attestation: cur.ConflictBaseAttest}
		if classifyFinalEvidence(b, kind, result, digest) == "conflict" {
			if err := m.appendConflictLocked(cur, digest, kind, result); err != nil {
				return true, err
			}
			return true, nil
		}
		if err := m.appendEvidenceLocked(cur, StateConflictClosed, digest, kind, result); err != nil {
			return false, err
		}
		return true, nil
	}
	if !IsFinalState(cur.State) {
		return false, nil
	}
	b := evidenceBase{State: cur.State, Anchor: cur.ReceiptDigest, Via: cur.AcceptedVia, Attestation: cur.AttestationResult}
	if classifyFinalEvidence(b, kind, result, digest) == "conflict" {
		if err := m.appendConflictLocked(cur, digest, kind, result); err != nil {
			return true, err
		}
		return true, nil
	}
	if err := m.appendEvidenceLocked(cur, cur.State, digest, kind, result); err != nil {
		return false, err
	}
	return true, nil
}

// resolutionDetailDigest derives the send_resolution detail digest.
func resolutionDetailDigest(action, requestID string, attempt int, eventTime string) string {
	raw := fmt.Sprintf("delegation-intent-resolution-v1\n%s\n%s\n%d\n%s", action, requestID, attempt, eventTime)
	sum := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("sha256:%x", sum[:])
}

// Abandon moves issuance_outcome_unknown to abandoned after the window (8.4).
func (m *Manager) Abandon(requestID, reason string) (*Intent, error) {
	if !delegationadminaudit.ValidReason(reason) {
		return nil, refusal(RefusalInvalid, "--reason must match [a-z0-9_]{1,64}")
	}
	m.intentMu.Lock()
	defer m.intentMu.Unlock()
	cur, err := m.journal.Intent(requestID)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, refusal(RefusalInvalid, "unknown request id")
	}
	if cur.State != StateIssuanceOutcomeUnknown {
		return nil, &RefusalError{Code: RefusalAbandonWindow, Message: fmt.Sprintf("intent is %s; only issuance_outcome_unknown may be abandoned", cur.State)}
	}
	notAfter, err := ids.Parse(cur.ChallengeNotAfter)
	if err != nil || ids.Format(notAfter) != cur.ChallengeNotAfter {
		return nil, fmt.Errorf("%w: challenge_not_after", ErrInvalid)
	}
	maxLife := cur.MaxLifetimeSeconds
	if maxLife <= 0 {
		if m.policy != nil {
			for i := range m.policy.Rules {
				if m.policy.Rules[i].RuleID == cur.RuleID {
					maxLife = int(m.policy.Rules[i].MaxLifetimeSeconds)
					break
				}
			}
		}
	}
	if maxLife <= 0 {
		return nil, fmt.Errorf("%w: max_lifetime_seconds unavailable", ErrInvalid)
	}
	now, err := m.Now()
	if err != nil {
		return nil, err
	}
	window := notAfter.Add(time.Duration(maxLife)*time.Second + 5*time.Second + 2*time.Second)
	if !now.After(window) {
		return nil, &RefusalError{Code: RefusalAbandonWindow,
			Message: fmt.Sprintf("too early: abandon after %s", ids.Format(window))}
	}
	eventTime := ids.Format(now)
	detail := resolutionDetailDigest("abandon", requestID, cur.Attempt, eventTime)
	p := resolutionPayload{
		V: 1, RequestID: requestID, Attempt: cur.Attempt, State: StateAbandoned,
		Reason: reason, ResolutionAction: "abandon", DetailDigest: detail, EventTime: eventTime,
	}
	if _, err := m.journal.Append(KindAbandoned, p); err != nil {
		return nil, err
	}
	if err := m.publishResolutionEventsLocked(requestID); err != nil {
		return nil, err
	}
	return m.journal.Intent(requestID)
}
