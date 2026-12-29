package delegationintents

import (
	"crypto/ed25519"
	"fmt"

	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

type journalIndex struct {
	intents map[string]*Intent
}

func newIndex() *journalIndex {
	return &journalIndex{intents: map[string]*Intent{}}
}

func cloneIntent(i *Intent) *Intent {
	if i == nil {
		return nil
	}
	c := *i
	c.Named = make(map[string]bool, len(i.Named))
	for k, v := range i.Named {
		c.Named[k] = v
	}
	c.EvidenceDigests = append([]string(nil), i.EvidenceDigests...)
	c.ConflictDigests = append([]string(nil), i.ConflictDigests...)
	c.ConflictBaseReceipt = append([]string(nil), i.ConflictBaseReceipt...)
	c.Resolutions = append([]ResolutionInfo(nil), i.Resolutions...)
	return &c
}

func sameBindings(i *Intent, b Bindings) bool {
	return i.RequestID == b.RequestID && i.ActionDigest == b.ActionDigest && i.RuleID == b.RuleID &&
		i.Issuer == b.Issuer && i.SubjectNode == b.SubjectNode && i.SubjectAgent == b.SubjectAgent &&
		i.RepresentedAgent == b.RepresentedAgent && i.AudienceNode == b.AudienceNode &&
		i.DestinationAgent == b.DestinationAgent && i.Operation == b.Operation &&
		i.MessageKind == b.MessageKind && i.Peer == b.Peer && i.FromAgent == b.FromAgent &&
		i.ToAgent == b.ToAgent && i.LogicalDigest == b.LogicalDigest
}

// apply validates one typed entry against the current state and updates it.
// Legacy entries without the typed schema are ignored by the state index.
func (idx *journalIndex) apply(e Entry, entryDigest string, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: node key", ErrCorrupt)
	}
	if !entryIsTyped(e) && e.Kind != KindConflict {
		return nil
	}
	if err := validateTypedEntry(e, pub); err != nil {
		return fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	decode := func(dst any) {
		if err := jcs.Unmarshal(e.Payload, dst); err != nil {
			// validateTypedEntry already proved the payload decodes.
			panic(err)
		}
	}
	update := func(i *Intent) {
		i.LastEntry = entryDigest
		i.LastSeq = e.Seq
	}
	bad := func(reason string) error {
		return fmt.Errorf("%w: %s at seq %d", ErrCorrupt, reason, e.Seq)
	}
	switch e.Kind {
	case KindPreparing:
		var p preparePayload
		decode(&p)
		if _, exists := idx.intents[p.RequestID]; exists {
			return bad("duplicate preparing")
		}
		i := &Intent{
			RequestID: p.RequestID, Attempt: 1, State: StatePreparing, MsgID: p.MsgID,
			ActionDigest: p.ActionDigest, Domain: p.Domain, RuleID: p.RuleID, Issuer: p.Issuer,
			SubjectNode: p.SubjectNode, SubjectAgent: p.SubjectAgent, RepresentedAgent: p.RepresentedAgent,
			AudienceNode: p.AudienceNode, DestinationAgent: p.DestinationAgent,
			Operation: p.Operation, MessageKind: p.MessageKind, Peer: p.Peer,
			FromAgent: p.FromAgent, ToAgent: p.ToAgent, LogicalDigest: p.LogicalDigest,
			PayloadHash: p.PayloadHash, Deadline: p.Deadline, MaxLifetimeSeconds: p.MaxLifetimeSeconds,
			Named: map[string]bool{},
		}
		i.FirstSeq = e.Seq
		update(i)
		idx.intents[p.RequestID] = i
	case KindRetry:
		var p retryPayload
		decode(&p)
		i := idx.intents[p.RequestID]
		if i == nil || !IsRetryable(i.State) || p.Attempt != i.Attempt+1 || p.PreviousEntry != i.LastEntry {
			return bad("retry transition")
		}
		i.Attempt, i.State, i.Reason = p.Attempt, StatePreparing, p.Reason
		i.Deadline, i.MaxLifetimeSeconds = p.Deadline, p.MaxLifetimeSeconds
		i.ChallengeID, i.ChallengeDigest, i.ChallengeNotAfter, i.IssueRequestDigest = "", "", "", ""
		i.CredentialID, i.CredentialDigest, i.CredentialNotAfter = "", "", ""
		update(i)
	case KindRequested:
		var p requestedPayload
		decode(&p)
		i := idx.intents[p.RequestID]
		if i == nil || i.State != StatePreparing || p.Attempt != i.Attempt {
			return bad("requested transition")
		}
		i.State = StateRequested
		i.ChallengeID, i.ChallengeDigest, i.ChallengeNotAfter, i.IssueRequestDigest =
			p.ChallengeID, p.ChallengeDigest, p.ChallengeNotAfter, p.IssueRequestDigest
		update(i)
	case KindRefused:
		var p simplePayload
		decode(&p)
		i := idx.intents[p.RequestID]
		if i == nil || (i.State != StatePreparing && i.State != StateRequested) || p.Attempt != i.Attempt {
			return bad("refused transition")
		}
		i.State, i.Reason = StateRefused, p.Reason
		update(i)
	case KindNotSent:
		var p simplePayload
		decode(&p)
		i := idx.intents[p.RequestID]
		if i == nil || (i.State != StatePreparing && i.State != StateRequested) || p.Attempt != i.Attempt {
			return bad("not_sent transition")
		}
		i.State, i.Reason = StateNotSent, p.Reason
		update(i)
	case KindUnknown:
		var p simplePayload
		decode(&p)
		i := idx.intents[p.RequestID]
		if i == nil || i.State != StateRequested || p.Attempt != i.Attempt {
			return bad("issuance_outcome_unknown transition")
		}
		i.State, i.Reason = StateIssuanceOutcomeUnknown, p.Reason
		update(i)
	case KindUnresolved:
		var p simplePayload
		decode(&p)
		i := idx.intents[p.RequestID]
		if i == nil || i.State != StateQueued || p.Attempt != i.Attempt {
			return bad("admission_unresolved transition")
		}
		i.State, i.Reason = StateAdmissionUnresolved, p.Reason
		update(i)
	case KindQueued:
		var p queuedPayload
		decode(&p)
		i := idx.intents[p.RequestID]
		if i == nil || (i.State != StatePreparing && i.State != StateRequested && i.State != StateIssuanceOutcomeUnknown) ||
			p.Attempt != i.Attempt {
			return bad("queued transition")
		}
		i.State = StateQueued
		i.CredentialID, i.CredentialDigest, i.CredentialNotAfter = p.CredentialID, p.CredentialDigest, p.CredentialNotAfter
		i.Deadline = p.Deadline
		update(i)
	case KindAccepted, KindRejected, KindUndeliverable:
		var probe map[string]any
		_ = jcs.Unmarshal(e.Payload, &probe)
		if _, isAtt := probe["attestation_digest"]; isAtt && e.Kind == KindAccepted {
			var p attestationStatePayload
			decode(&p)
			i := idx.intents[p.RequestID]
			if i == nil || i.State != StateAdmissionUnresolved || p.Attempt != i.Attempt {
				return bad("attestation accepted transition")
			}
			i.State, i.AcceptedVia, i.AttestationDigest, i.AttestationResult = StateAccepted, "attestation", p.AttestationDigest, p.AttestationResult
			i.Named[p.AttestationDigest] = true
			if p.ResolutionAction != "" {
				i.Resolutions = append(i.Resolutions, ResolutionInfo{EntryDigest: entryDigest, Action: p.ResolutionAction, DetailDigest: p.DetailDigest, EventTime: p.EventTime, Reason: p.Reason, State: p.State})
			}
			update(i)
		} else {
			var p receiptStatePayload
			decode(&p)
			i := idx.intents[p.RequestID]
			if i == nil || (i.State != StateQueued && i.State != StateAdmissionUnresolved) || p.Attempt != i.Attempt {
				return bad("receipt final transition")
			}
			i.State = p.State
			i.ReceiptDigest = p.ReceiptDigest
			i.AcceptedVia = "receipt"
			if e.Kind == KindAccepted {
				i.AcceptedVia = "receipt"
			}
			i.Named[p.ReceiptDigest] = true
			update(i)
		}
	case KindResolved:
		var p attestationStatePayload
		decode(&p)
		i := idx.intents[p.RequestID]
		if i == nil || i.State != StateAdmissionUnresolved || p.Attempt != i.Attempt {
			return bad("resolved transition")
		}
		i.State, i.AttestationDigest, i.AttestationResult = StateResolvedNotAdmitted, p.AttestationDigest, p.AttestationResult
		i.ReceiptDigest = ""
		i.AcceptedVia = ""
		i.Named[p.AttestationDigest] = true
		if p.ResolutionAction != "" {
			i.Resolutions = append(i.Resolutions, ResolutionInfo{EntryDigest: entryDigest, Action: p.ResolutionAction, DetailDigest: p.DetailDigest, EventTime: p.EventTime, Reason: p.Reason, State: p.State})
		}
		update(i)
	case KindAbandoned, KindConflictClose:
		var p resolutionPayload
		decode(&p)
		i := idx.intents[p.RequestID]
		if i == nil || p.Attempt != i.Attempt {
			return bad("resolution transition")
		}
		if e.Kind == KindAbandoned && i.State != StateIssuanceOutcomeUnknown {
			return bad("abandoned transition")
		}
		if e.Kind == KindConflictClose && i.State != StateConflict {
			return bad("conflict_closed transition")
		}
		i.State = p.State
		i.Reason = p.Reason
		if e.Kind == KindAbandoned {
			i.Named[p.DetailDigest] = true
		}
		i.Resolutions = append(i.Resolutions, ResolutionInfo{
			EntryDigest: entryDigest, Action: p.ResolutionAction, DetailDigest: p.DetailDigest,
			EventTime: p.EventTime, Reason: p.Reason, State: p.State,
		})
		update(i)
	case KindAttestRequest:
		var p attestRequestPayload
		decode(&p)
		i := idx.intents[p.RequestID]
		if i == nil || p.Attempt != i.Attempt || i.State != StateAdmissionUnresolved || p.State != StateAdmissionUnresolved {
			return bad("attestation_request transition")
		}
		i.AttestationRequestDigest = p.RequestDigest
		update(i)
	case KindEvidence:
		var p evidencePayload
		decode(&p)
		i := idx.intents[p.RequestID]
		if i == nil || p.Attempt != i.Attempt || p.State != i.State {
			return bad("evidence transition")
		}
		if p.Digest == i.ReceiptDigest && i.State == StateAccepted && i.AcceptedVia == "receipt" {
			// duplicate of the anchor: no state change
		}
		if !i.Named[p.Digest] {
			i.Named[p.Digest] = true
			i.EvidenceDigests = append(i.EvidenceDigests, p.Digest)
			if i.State == StateAccepted && i.AcceptedVia == "attestation" && i.ReceiptDigest == "" &&
				p.EvidenceKind == "receipt" && p.Result == "accepted" {
				i.ReceiptDigest = p.Digest
			}
			// An accepted receipt after attestation-based acceptance that is
			// already in conflict (or closing one) becomes the pre-conflict
			// anchor so a second distinct accepted receipt conflicts.
			if (i.State == StateConflict || i.State == StateConflictClosed) &&
				i.ConflictBaseState == StateAccepted && i.ConflictBaseVia == "attestation" &&
				i.ConflictBaseAnchor == "" && p.EvidenceKind == "receipt" && p.Result == "accepted" {
				i.ConflictBaseAnchor = p.Digest
			}
		}
		if p.ResolutionAction != "" {
			i.Resolutions = append(i.Resolutions, ResolutionInfo{EntryDigest: entryDigest, Action: p.ResolutionAction, DetailDigest: p.DetailDigest, EventTime: p.EventTime, Reason: p.Reason, State: p.State})
		}
		update(i)
	case KindConflict:
		var p conflictPayload
		decode(&p)
		i := idx.intents[p.RequestID]
		if i == nil || p.Attempt != i.Attempt {
			return bad("conflict attempt")
		}
		if i.State == StateConflict {
			return bad("conflict while already conflict")
		}
		if i.State != StateAdmissionUnresolved && i.State != StateConflictClosed && !IsFinalState(i.State) {
			return bad("conflict transition")
		}
		if p.ConflictBody.RequestID != i.RequestID || p.ConflictBody.PriorState != i.State {
			return bad("conflict body prior state")
		}
		if i.ConflictBaseState == "" {
			i.ConflictBaseState = i.State
			i.ConflictBaseAnchor = i.ReceiptDigest
			i.ConflictBaseVia = i.AcceptedVia
			i.ConflictBaseAttest = i.AttestationResult
		}
		i.State = StateConflict
		i.Named[p.ConflictBody.Digest] = true
		i.ConflictDigests = append(i.ConflictDigests, p.ConflictBody.Digest)
		if p.ResolutionAction != "" {
			i.Resolutions = append(i.Resolutions, ResolutionInfo{EntryDigest: entryDigest, Action: p.ResolutionAction, DetailDigest: p.DetailDigest, EventTime: p.EventTime, Reason: p.Reason, State: p.State})
		}
		update(i)
	default:
		return bad("unknown typed kind")
	}
	return nil
}

// validateTransition checks a candidate typed entry against current state
// without mutating it.
func (idx *journalIndex) validateTransition(e Entry, entryDigest string, pub ed25519.PublicKey) error {
	if !entryIsTyped(e) && e.Kind != KindConflict {
		return nil
	}
	cp := &journalIndex{intents: map[string]*Intent{}}
	for k, v := range idx.intents {
		cp.intents[k] = cloneIntent(v)
	}
	return cp.apply(e, entryDigest, pub)
}

// rewriteDeadlineCanonical is used only by tests through parse errors.
var _ = ids.Now
