package delegationintents

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/store"
)

func (m *Manager) eventTime() time.Time {
	if t, err := m.Now(); err == nil {
		return t
	}
	return time.Now().UTC()
}

// appendAuditEventBytes idempotently appends one canonical event to the admin
// audit stream. An existing id with another digest is ErrConflict (refusing
// start as storage_integrity_failure).
func appendAuditEvent(stream *delegationadminaudit.Stream, ev *delegationadminaudit.Event) error {
	d, err := ev.Digest()
	if err != nil {
		return fmt.Errorf("%w: audit event digest: %w", ErrStorageIntegrityFailure, err)
	}
	have, found, err := stream.LookupDigest(ev.EventID)
	if err != nil {
		return fmt.Errorf("%w: admin audit lookup: %w", ErrStorageIntegrityFailure, err)
	}
	if found {
		if have != d {
			return fmt.Errorf("%w: %w: conflicting event bytes for %s", ErrStorageIntegrityFailure, ErrConflict, ev.EventID)
		}
		return nil
	}
	if _, err := stream.Append(*ev); err != nil {
		if errors.Is(err, ErrConflict) {
			return fmt.Errorf("%w: %w: conflicting event bytes for %s", ErrStorageIntegrityFailure, ErrConflict, ev.EventID)
		}
		return fmt.Errorf("%w: admin audit append: %w", ErrStorageIntegrityFailure, err)
	}
	return nil
}

// conflictPublicationError marks a failure to publish conflict events that is
// not conflicting event bytes. CloseConflict turns it into the
// conflict_publication_pending refusal and offline sender recovery preserves
// it for the close-conflict command path; conflicting bytes stay an integrity
// failure.
func conflictPublicationError(err error) error {
	if err == nil || errors.Is(err, ErrConflict) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrConflictPublication, err)
}

// publishAuditEventsLocked publishes every conflict integrity_failure event
// and every resolution send_resolution event from durable intent entries.
// Caller holds intentMu. requestID empties mean every intent.
func (m *Manager) publishAuditEventsLocked(requestID string) error {
	entries, err := m.journal.Entries()
	if err != nil {
		return err
	}
	intents, err := m.journal.Intents()
	if err != nil {
		return err
	}
	var events []*delegationadminaudit.Event
	for _, e := range entries {
		if e.Kind != KindConflict || !entryIsTyped(e) {
			continue
		}
		var probe conflictPayload
		if err := jcsUnmarshal(e.Payload, &probe); err != nil {
			return err
		}
		if requestID != "" && probe.RequestID != requestID {
			continue
		}
		ev, _, _, err := ConflictEntryEvent(e.Payload, m.pub)
		if err != nil {
			return err
		}
		events = append(events, ev)
	}
	actor := identityFingerprint(m.pub)
	for _, intent := range intents {
		if requestID != "" && intent.RequestID != requestID {
			continue
		}
		for _, res := range intent.Resolutions {
			ev, _, err := delegationadminaudit.NewSendResolutionEvent(m.nodeID, actor,
				intent.RequestID, res.Action, res.DetailDigest, res.EventTime, res.Reason)
			if err != nil {
				return fmt.Errorf("%w: resolution event: %v", ErrStorageIntegrityFailure, err)
			}
			events = append(events, ev)
		}
	}
	if len(events) == 0 {
		return nil
	}
	stream, err := m.openAdminRead()
	if err != nil {
		return conflictPublicationError(fmt.Errorf("%w: admin audit open: %w", ErrStorageIntegrityFailure, err))
	}
	var outErr error
	for _, ev := range events {
		if err := appendAuditEvent(stream, ev); err != nil {
			outErr = conflictPublicationError(err)
			break
		}
	}
	if cerr := stream.Close(); outErr == nil && cerr != nil {
		outErr = conflictPublicationError(fmt.Errorf("%w: admin audit close: %w", ErrStorageIntegrityFailure, cerr))
	}
	return outErr
}

func (m *Manager) publishConflictEventsLocked(requestID string) error {
	return m.publishAuditEventsLocked(requestID)
}

func (m *Manager) publishResolutionEventsLocked(requestID string) error {
	return m.publishAuditEventsLocked(requestID)
}

func receiptStage(raw json.RawMessage) string {
	e, err := envelope.Parse(raw)
	if err != nil {
		return ""
	}
	switch e.CorrelationID {
	case envelope.StageAccepted, envelope.StageRejected, envelope.StageUndeliverable:
		return e.CorrelationID
	}
	return ""
}

func stageState(stage string) string {
	switch stage {
	case envelope.StageAccepted:
		return StateAccepted
	case envelope.StageRejected:
		return StateRejected
	case envelope.StageUndeliverable:
		return StateUndeliverable
	}
	return ""
}

func terminalRowReceipt(row *store.OutRecord) (string, json.RawMessage, bool) {
	if row == nil {
		return "", nil, false
	}
	want := ""
	switch row.State {
	case envelope.Accepted:
		want = envelope.StageAccepted
	case envelope.Rejected:
		want = envelope.StageRejected
	case envelope.FailedUndelivered:
		want = envelope.StageUndeliverable
	default:
		return "", nil, false
	}
	for i, raw := range row.Receipts {
		stage := receiptStage(raw)
		if stage == "" && i < len(row.ReceiptStages) {
			stage = row.ReceiptStages[i]
		}
		if stage == want {
			return stage, append(json.RawMessage(nil), raw...), true
		}
	}
	return "", nil, false
}

func protectedMatches(intent *Intent, row *store.OutRecord) bool {
	return intent != nil && row != nil && row.Kind == envelope.KindProtected && !row.IsReceipt &&
		row.MsgID == intent.MsgID && row.IdempotencyKey == intent.RequestID &&
		row.Protected != nil && row.Protected.ActionDigest == intent.ActionDigest &&
		row.StoredProtected()
}

func (m *Manager) intentByMsgIDLocked(msgID string) (*Intent, error) {
	all, err := m.journal.Intents()
	if err != nil {
		return nil, err
	}
	for _, i := range all {
		if i.MsgID == msgID {
			return i, nil
		}
	}
	return nil, nil
}

// reconcileIntentEvidenceLocked applies the row receipts to a final/conflict
// intent and publishes its pending events. Caller holds intentMu.
func (m *Manager) reconcileIntentEvidenceLocked(intent *Intent, row *store.OutRecord) (bool, error) {
	if intent == nil || row == nil {
		return false, nil
	}
	if !IsFinalState(intent.State) && intent.State != StateConflict {
		return false, nil
	}
	changed := false
	now := m.eventTime()
	all := make([]json.RawMessage, 0, len(row.Receipts)+len(row.Evidence))
	all = append(all, row.Receipts...)
	all = append(all, row.Evidence...)
	for _, raw := range all {
		stage := receiptStage(raw)
		if stage == "" {
			continue
		}
		digest := ReceiptDigest(raw)
		cur, err := m.journal.Intent(intent.RequestID)
		if err != nil {
			return changed, err
		}
		if cur == nil || cur.Named[digest] {
			continue
		}
		ch, err := m.applyEvidenceLocked(intent.RequestID, digest, "receipt", stage, now)
		if err != nil {
			return true, err
		}
		if ch {
			changed = true
		}
	}
	if err := m.publishAuditEventsLocked(intent.RequestID); err != nil {
		return changed, err
	}
	return changed, nil
}

// reconcileRowLocked performs intent reconciliation for one msg_id. Caller
// holds the row evidence lock and intentMu. crash applies the recovery-only
// rule that a preparing/requested intent without a row crashed (live row
// reconciliation never finalizes unrelated or in-flight attempts).
func (m *Manager) reconcileRowLocked(msgID string, crash bool) (bool, error) {
	intent, err := m.intentByMsgIDLocked(msgID)
	if err != nil || intent == nil {
		return false, err
	}
	row, _ := m.durableRowLocked(msgID)
	changed := false
	for i := 0; i < 6; i++ {
		cur, err := m.journal.Intent(intent.RequestID)
		if err != nil {
			return changed, err
		}
		if cur == nil {
			break
		}
		switch cur.State {
		case StatePreparing, StateRequested:
			if row != nil && protectedMatches(cur, row) {
				if err := m.recordQueuedLocked(cur.RequestID, cur.Attempt, row.Protected.CredentialID,
					row.Protected.CredentialDigest, row.Protected.CredentialExpiry); err != nil {
					return changed, err
				}
				changed = true
				continue
			}
			if !crash {
				i = 6
				break
			}
			if cur.State == StatePreparing {
				if err := m.recordNotSentLocked(cur.RequestID, cur.Attempt, "crash_before_request"); err != nil {
					return changed, err
				}
			} else {
				if err := m.recordIssuanceUnknownLocked(cur.RequestID, cur.Attempt, "crash_after_requested"); err != nil {
					return changed, err
				}
			}
			changed = true
			i = 6
		case StateIssuanceOutcomeUnknown:
			if row != nil && protectedMatches(cur, row) {
				if err := m.recordQueuedLocked(cur.RequestID, cur.Attempt, row.Protected.CredentialID,
					row.Protected.CredentialDigest, row.Protected.CredentialExpiry); err != nil {
					return changed, err
				}
				changed = true
				continue
			}
			i = 6
		case StateQueued:
			if row == nil {
				i = 6
				break
			}
			if row.State == envelope.Expired {
				p := simplePayload{V: 1, RequestID: cur.RequestID, Attempt: cur.Attempt,
					State: StateAdmissionUnresolved, Reason: "protected deadline passed"}
				if _, err := m.journal.Append(KindUnresolved, p); err != nil {
					return changed, err
				}
				changed = true
				continue
			}
			if stage, raw, ok := terminalRowReceipt(row); ok {
				state := stageState(stage)
				if err := receiptStateTransitionLocked(m, cur, state, ReceiptDigest(raw)); err != nil {
					return changed, err
				}
				changed = true
				continue
			}
			i = 6
		case StateAdmissionUnresolved:
			if row == nil {
				i = 6
				break
			}
			if stage, raw, ok := terminalRowReceipt(row); ok {
				state := stageState(stage)
				if err := receiptStateTransitionLocked(m, cur, state, ReceiptDigest(raw)); err != nil {
					return changed, err
				}
				changed = true
				continue
			}
			i = 6
		default:
			i = 6
		}
	}
	cur, err := m.journal.Intent(intent.RequestID)
	if err != nil {
		return changed, err
	}
	if cur != nil && row != nil && (IsFinalState(cur.State) || cur.State == StateConflict) {
		ch, err := m.reconcileIntentEvidenceLocked(cur, row)
		changed = changed || ch
		if err != nil {
			return changed, err
		}
	} else if cur != nil {
		if err := m.publishAuditEventsLocked(cur.RequestID); err != nil {
			return changed, err
		}
	}
	return changed, nil
}

// Reconcile runs intent reconciliation over every intent. It acquires each
// row evidence lock before the intent lock.
func (m *Manager) Reconcile() (bool, error) {
	all, err := m.journal.Intents()
	if err != nil {
		return false, err
	}
	changedAny := false
	for _, intent := range all {
		if intent.MsgID == "" {
			continue
		}
		l := m.rowLock(intent.MsgID)
		l.Lock()
		m.intentMu.Lock()
		ch, rerr := m.reconcileRowLocked(intent.MsgID, true)
		m.intentMu.Unlock()
		l.Unlock()
		if rerr != nil {
			return changedAny, rerr
		}
		changedAny = changedAny || ch
	}
	return changedAny, nil
}

// ReconcileRow reconciles one row's intent and evidence after a receipt
// commit or durable retry.
func (m *Manager) ReconcileRow(msgID string) (bool, error) {
	l := m.rowLock(msgID)
	l.Lock()
	m.intentMu.Lock()
	changed, err := m.reconcileRowLocked(msgID, false)
	if err == nil {
		_, eerr := m.reconcileEvidenceRowLocked(msgID)
		if eerr != nil {
			err = eerr
		}
	}
	m.intentMu.Unlock()
	l.Unlock()
	return changed, err
}

func (m *Manager) reconcileEvidenceRowLocked(msgID string) (bool, error) {
	intent, err := m.intentByMsgIDLocked(msgID)
	if err != nil || intent == nil {
		return false, err
	}
	cur, err := m.journal.Intent(intent.RequestID)
	if err != nil || cur == nil {
		return false, err
	}
	row, _ := m.durableRowLocked(msgID)
	if row != nil && (IsFinalState(cur.State) || cur.State == StateConflict) {
		return m.reconcileIntentEvidenceLocked(cur, row)
	}
	if err := m.publishAuditEventsLocked(cur.RequestID); err != nil {
		return false, err
	}
	return false, nil
}

// ReconcileEvidence runs E (design 8.4): each durable receipt digest on the
// row of a final or conflict intent not named in its journal gets evidence or
// conflict; every conflict entry's event is published from its bytes. It
// treats rows with an evidenceUnsynced marker as having no durable evidence.
func (m *Manager) ReconcileEvidence() (outstanding bool, err error) {
	// A retry that still cannot confirm durability leaves its marker in
	// place; E reports outstanding and processes only the durable view.
	_, _ = m.RetryUnsynced()
	all, err2 := m.journal.Intents()
	if err2 != nil {
		return true, err2
	}
	for _, intent := range all {
		if intent.MsgID == "" {
			continue
		}
		l := m.rowLock(intent.MsgID)
		l.Lock()
		m.intentMu.Lock()
		cur, cerr := m.journal.Intent(intent.RequestID)
		if cerr != nil {
			m.intentMu.Unlock()
			l.Unlock()
			return true, cerr
		}
		row, _ := m.durableRowLocked(intent.MsgID)
		marked := m.HasUnsynced(intent.MsgID)
		if cur != nil && row != nil && (IsFinalState(cur.State) || cur.State == StateConflict) {
			if _, e := m.reconcileIntentEvidenceLocked(cur, row); e != nil {
				m.intentMu.Unlock()
				l.Unlock()
				return true, e
			}
		}
		if e := m.publishAuditEventsLocked(intent.RequestID); e != nil {
			m.intentMu.Unlock()
			l.Unlock()
			return true, e
		}
		if marked {
			outstanding = true
		}
		cur2, _ := m.journal.Intent(intent.RequestID)
		if cur2 != nil && row != nil && (IsFinalState(cur2.State) || cur2.State == StateConflict) {
			for _, raw := range append(append([]json.RawMessage(nil), row.Receipts...), row.Evidence...) {
				if receiptStage(raw) == "" {
					continue
				}
				if !cur2.Named[ReceiptDigest(raw)] {
					outstanding = true
				}
			}
		}
		m.intentMu.Unlock()
		l.Unlock()
	}
	if e := m.publishAuditEventsLocked(""); e != nil {
		return true, e
	}
	m.evidenceMu.Lock()
	if len(m.unsynced) > 0 {
		outstanding = true
	}
	m.evidenceMu.Unlock()
	return outstanding, nil
}

// IntentOutstanding reports whether any intent is non-final or conflicting
// (the 9.2 retirement/release predicate).
func (m *Manager) IntentOutstanding() (bool, error) {
	all, err := m.journal.Intents()
	if err != nil {
		return true, err
	}
	for _, i := range all {
		if i.State == StateConflict || !IsFinalState(i.State) {
			return true, nil
		}
	}
	return false, nil
}

// Outstanding reports non-final/conflicting intents or E outstanding work.
func (m *Manager) Outstanding() (bool, error) {
	out, err := m.IntentOutstanding()
	if err != nil || out {
		return out, err
	}
	return m.ReconcileEvidence()
}

// EnsureDurability confirms the outbox directory and row bytes before any
// receipt-derived state is consumed at recovery.
func (m *Manager) EnsureDurability() error {
	if err := m.outbox.ConfirmOutboxDurable(); err != nil {
		return fmt.Errorf("%w: outbox durability confirmation failed: %v", ErrStorageIntegrityFailure, err)
	}
	return nil
}

// helper wrappers to avoid importing jcs/identity in multiple files
func jcsUnmarshal(raw []byte, dst any) error { return jsonUnmarshalJCS(raw, dst) }

func identityFingerprint(pub []byte) string {
	return identity.Fingerprint(ed25519.PublicKey(pub))
}
