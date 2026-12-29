package delegationintents

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// Intent states (operator enablement 8.4).
const (
	StatePreparing              = "preparing"
	StateRequested              = "requested"
	StateNotSent                = "not_sent"
	StateRefused                = "refused"
	StateQueued                 = "queued"
	StateIssuanceOutcomeUnknown = "issuance_outcome_unknown"
	StateAdmissionUnresolved    = "admission_unresolved"
	StateAccepted               = "accepted"
	StateRejected               = "rejected"
	StateUndeliverable          = "undeliverable"
	StateAbandoned              = "abandoned"
	StateResolvedNotAdmitted    = "resolved_not_admitted"
	StateConflict               = "conflict"
	StateConflictClosed         = "conflict_closed"
)

// Entry kinds.
const (
	KindPreparing     = "preparing"
	KindRetry         = "retry"
	KindRequested     = "requested"
	KindRefused       = "refused"
	KindNotSent       = "not_sent"
	KindQueued        = "queued"
	KindAccepted      = "accepted"
	KindRejected      = "rejected"
	KindUndeliverable = "undeliverable"
	KindUnresolved    = "admission_unresolved"
	KindUnknown       = "issuance_outcome_unknown"
	KindAbandoned     = "abandoned"
	KindResolved      = "resolved_not_admitted"
	KindConflict      = "conflict"
	KindConflictClose = "conflict_closed"
	KindEvidence      = "evidence"
	KindAttestRequest = "attestation_request"
)

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
var digestRE2 = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// IsFinalState reports whether state ends a logical operation.
func IsFinalState(state string) bool {
	switch state {
	case StateNotSent, StateRefused, StateAccepted, StateRejected, StateUndeliverable,
		StateAbandoned, StateResolvedNotAdmitted, StateConflictClosed:
		return true
	}
	return false
}

// IsRetryable reports whether an intent in state may be retried.
func IsRetryable(state string) bool { return state == StateNotSent || state == StateRefused }

// IsFinal reports whether the intent state is final.
func (i *Intent) IsFinal() bool { return i != nil && IsFinalState(i.State) }

// Intent is the replay-rebuilt state of one request id.
type Intent struct {
	RequestID          string
	Attempt            int
	State              string
	MsgID              string
	ActionDigest       string
	Domain             string
	RuleID             string
	Issuer             string
	SubjectNode        string
	SubjectAgent       string
	RepresentedAgent   string
	AudienceNode       string
	DestinationAgent   string
	Operation          string
	MessageKind        string
	Peer               string
	FromAgent          string
	ToAgent            string
	LogicalDigest      string
	PayloadHash        string
	Deadline           string
	MaxLifetimeSeconds int

	ChallengeID              string
	ChallengeDigest          string
	ChallengeNotAfter        string
	IssueRequestDigest       string
	AttestationRequestDigest string

	CredentialID       string
	CredentialDigest   string
	CredentialNotAfter string

	ReceiptDigest     string // anchor receipt (receipt-based final, or first accepted after attestation)
	AcceptedVia       string // "receipt" or "attestation" for accepted
	AttestationDigest string
	AttestationResult string
	Reason            string

	// ConflictBase* preserve the state before the first conflict so a closed
	// conflict classifies later evidence against it.
	ConflictBaseState   string
	ConflictBaseAnchor  string
	ConflictBaseVia     string
	ConflictBaseAttest  string
	ConflictBaseReceipt []string

	// Named holds every evidence digest already recorded in the journal for
	// this intent (state receipts, evidence entries, conflict digests).
	Named map[string]bool
	// EvidenceDigests lists evidence entries in order.
	EvidenceDigests []string
	// ConflictDigests lists conflict digests in order.
	ConflictDigests []string
	// FirstSeq is the journal sequence of the creating preparing entry.
	FirstSeq uint64
	// LastEntry is the digest of the latest entry of this intent.
	LastEntry string
	LastSeq   uint64

	// Resolutions lists resolution state entries in journal order so E can
	// ensure their send_resolution audit events are published.
	Resolutions []ResolutionInfo
}

// ResolutionInfo is one abandon, resolve or close resolution entry.
type ResolutionInfo struct {
	EntryDigest  string
	Action       string
	DetailDigest string
	EventTime    string
	Reason       string
	State        string
}

// Bindings are the immutable identities of one request id (8.2 step 5).
type Bindings struct {
	RequestID          string
	ActionDigest       string
	Domain             string
	RuleID             string
	Issuer             string
	SubjectNode        string
	SubjectAgent       string
	RepresentedAgent   string
	AudienceNode       string
	DestinationAgent   string
	Operation          string
	MessageKind        string
	Peer               string
	FromAgent          string
	ToAgent            string
	LogicalDigest      string
	PayloadHash        string
	MaxLifetimeSeconds int
}

// ConflictBody is the canonical conflict body of design 8.4. Its JCS bytes are
// hashed into the stored event's detail_digest.
type ConflictBody = delegationadminaudit.IntentConflictBody

// Typed payloads. "v":1 distinguishes validated entries from the earlier
// minimal journal fixture entries.
type preparePayload struct {
	V                  int    `json:"v"`
	RequestID          string `json:"request_id"`
	Attempt            int    `json:"attempt"`
	State              string `json:"state"`
	ActionDigest       string `json:"action_digest"`
	Domain             string `json:"domain"`
	RuleID             string `json:"rule_id"`
	Issuer             string `json:"issuer"`
	SubjectNode        string `json:"subject_node"`
	SubjectAgent       string `json:"subject_agent"`
	RepresentedAgent   string `json:"represented_agent"`
	AudienceNode       string `json:"audience_node"`
	DestinationAgent   string `json:"destination_agent"`
	Operation          string `json:"operation"`
	MessageKind        string `json:"message_kind"`
	Peer               string `json:"peer"`
	FromAgent          string `json:"from_agent"`
	ToAgent            string `json:"to_agent"`
	MsgID              string `json:"msg_id"`
	LogicalDigest      string `json:"logical_digest"`
	Deadline           string `json:"deadline"`
	PayloadHash        string `json:"payload_hash,omitempty"`
	MaxLifetimeSeconds int    `json:"max_lifetime_seconds,omitempty"`
}

type retryPayload struct {
	V                  int    `json:"v"`
	RequestID          string `json:"request_id"`
	Attempt            int    `json:"attempt"`
	State              string `json:"state"`
	Reason             string `json:"reason"`
	PreviousEntry      string `json:"previous_entry"`
	Deadline           string `json:"deadline"`
	MaxLifetimeSeconds int    `json:"max_lifetime_seconds"`
}

type requestedPayload struct {
	V                  int    `json:"v"`
	RequestID          string `json:"request_id"`
	Attempt            int    `json:"attempt"`
	State              string `json:"state"`
	ChallengeID        string `json:"challenge_id"`
	ChallengeDigest    string `json:"challenge_digest"`
	ChallengeNotAfter  string `json:"challenge_not_after"`
	IssueRequestDigest string `json:"issue_request_digest"`
}

type simplePayload struct {
	V         int    `json:"v"`
	RequestID string `json:"request_id"`
	Attempt   int    `json:"attempt"`
	State     string `json:"state"`
	Reason    string `json:"reason,omitempty"`
}

type queuedPayload struct {
	V                  int    `json:"v"`
	RequestID          string `json:"request_id"`
	Attempt            int    `json:"attempt"`
	State              string `json:"state"`
	CredentialID       string `json:"credential_id"`
	CredentialDigest   string `json:"credential_digest"`
	CredentialNotAfter string `json:"credential_not_after"`
	Deadline           string `json:"deadline"`
}

type receiptStatePayload struct {
	V             int    `json:"v"`
	RequestID     string `json:"request_id"`
	Attempt       int    `json:"attempt"`
	State         string `json:"state"`
	ReceiptDigest string `json:"receipt_digest"`
}

type attestationStatePayload struct {
	V                 int    `json:"v"`
	RequestID         string `json:"request_id"`
	Attempt           int    `json:"attempt"`
	State             string `json:"state"`
	AttestationDigest string `json:"attestation_digest"`
	AttestationResult string `json:"attestation_result"`
	Reason            string `json:"reason,omitempty"`
	ResolutionAction  string `json:"resolution_action,omitempty"`
	DetailDigest      string `json:"detail_digest,omitempty"`
	EventTime         string `json:"event_time,omitempty"`
}

type resolutionPayload struct {
	V                  int    `json:"v"`
	RequestID          string `json:"request_id"`
	Attempt            int    `json:"attempt"`
	State              string `json:"state"`
	Reason             string `json:"reason"`
	ResolutionAction   string `json:"resolution_action"`
	DetailDigest       string `json:"detail_digest"`
	EventTime          string `json:"event_time"`
	AttestationDigest  string `json:"attestation_digest,omitempty"`
	AttestationResult  string `json:"attestation_result,omitempty"`
	ConflictBodyDigest string `json:"conflict_body_digest,omitempty"`
}

type attestRequestPayload struct {
	V             int    `json:"v"`
	RequestID     string `json:"request_id"`
	Attempt       int    `json:"attempt"`
	State         string `json:"state"`
	RequestDigest string `json:"request_digest"`
}

type evidencePayload struct {
	V                int    `json:"v"`
	RequestID        string `json:"request_id"`
	Attempt          int    `json:"attempt"`
	State            string `json:"state"`
	Digest           string `json:"digest"`
	EvidenceKind     string `json:"evidence_kind"`
	Result           string `json:"result,omitempty"`
	Reason           string `json:"reason,omitempty"`
	ResolutionAction string `json:"resolution_action,omitempty"`
	DetailDigest     string `json:"detail_digest,omitempty"`
	EventTime        string `json:"event_time,omitempty"`
}

type conflictPayload struct {
	V                int                                     `json:"v"`
	RequestID        string                                  `json:"request_id"`
	Attempt          int                                     `json:"attempt"`
	State            string                                  `json:"state"`
	ConflictBody     delegationadminaudit.IntentConflictBody `json:"conflict_body"`
	ReceiverNode     string                                  `json:"receiver_node"`
	EventBytes       string                                  `json:"event_bytes"`
	Reason           string                                  `json:"reason,omitempty"`
	ResolutionAction string                                  `json:"resolution_action,omitempty"`
	DetailDigest     string                                  `json:"detail_digest,omitempty"`
	EventTime        string                                  `json:"event_time,omitempty"`
}

// digestBytes is the package-local sha256 helper.
func digestBytes(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

// LogicalDigest computes L (design 8.1).
func LogicalDigest(a *delegationexchange.Action, ruleID string) (string, error) {
	if a == nil || ruleID == "" {
		return "", fmt.Errorf("%w: action and rule_id required", ErrInvalid)
	}
	cp := *a
	cp.RequestID = ""
	cp.IdempotencyKey = ""
	raw, err := jcs.Marshal(&cp)
	if err != nil {
		return "", fmt.Errorf("%w: logical action: %v", ErrInvalid, err)
	}
	var b bytes.Buffer
	b.WriteString("delegation-logical-operation-v1\n")
	b.Write(raw)
	b.WriteString("\n")
	b.WriteString(ruleID)
	sum := sha256.Sum256(b.Bytes())
	return fmt.Sprintf("sha256:%x", sum[:]), nil
}

// EntryDigest returns the sha256 of the canonical signed entry line.
func EntryDigest(e Entry) (string, error) {
	raw, err := encodeEntry(e)
	if err != nil {
		return "", err
	}
	return digestBytes(raw), nil
}

func validateRequestID(s string) error {
	if !uuidRE.MatchString(s) {
		return fmt.Errorf("%w: request_id", ErrInvalid)
	}
	return nil
}

func validState(s string) bool {
	switch s {
	case StatePreparing, StateRequested, StateNotSent, StateRefused, StateQueued,
		StateIssuanceOutcomeUnknown, StateAdmissionUnresolved, StateAccepted,
		StateRejected, StateUndeliverable, StateAbandoned, StateResolvedNotAdmitted,
		StateConflict, StateConflictClosed:
		return true
	}
	return false
}

func validateOptionalResolution(action, detail, eventTime, reason string) error {
	if action == "" && detail == "" && eventTime == "" && reason == "" {
		return nil
	}
	if action == "" || !digestRE2.MatchString(detail) || !delegationadminaudit.ValidReason(reason) {
		return fmt.Errorf("%w: resolution fields", ErrCorrupt)
	}
	if _, err := ids.Parse(eventTime); err != nil || ids.Format(mustTime(eventTime)) != eventTime {
		return fmt.Errorf("%w: resolution event_time", ErrCorrupt)
	}
	return nil
}

func typedPayload(e Entry) (bool, int, error) {
	v, err := jcs.Decode(e.Payload)
	if err != nil {
		return false, 0, fmt.Errorf("%w: payload", ErrCorrupt)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return false, 0, fmt.Errorf("%w: payload object", ErrCorrupt)
	}
	rawV, has := obj["v"]
	if !has {
		return false, 0, nil
	}
	n, ok := rawV.(json.Number)
	if !ok {
		return true, 0, fmt.Errorf("%w: payload version", ErrCorrupt)
	}
	iv, err := n.Int64()
	if err != nil || iv != 1 {
		return true, 0, fmt.Errorf("%w: payload version", ErrCorrupt)
	}
	return true, 1, nil
}

// validateTypedEntry validates a v:1 entry's structure and, for conflict
// entries, the conflict body digest and embedded canonical event bytes.
func validateTypedEntry(e Entry, pub ed25519.PublicKey) error {
	typed, _, err := typedPayload(e)
	if err != nil {
		return err
	}
	if e.Kind == KindConflict {
		typed = true
	}
	if !typed && e.Kind != KindConflict {
		return nil
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: node key", ErrCorrupt)
	}
	decode := func(dst any) error {
		if err := jcs.Unmarshal(e.Payload, dst); err != nil {
			return fmt.Errorf("%w: typed payload %s: %v", ErrCorrupt, e.Kind, err)
		}
		return nil
	}
	checkCommon := func(requestID string, attempt int, state string) error {
		if err := validateRequestID(requestID); err != nil {
			return fmt.Errorf("%w: %v", ErrCorrupt, err)
		}
		if attempt < 1 || !validState(state) {
			return fmt.Errorf("%w: attempt or state", ErrCorrupt)
		}
		return nil
	}
	switch e.Kind {
	case KindPreparing:
		var p preparePayload
		if err := decode(&p); err != nil {
			return err
		}
		if err := checkCommon(p.RequestID, p.Attempt, p.State); err != nil {
			return err
		}
		if p.State != StatePreparing || p.Attempt != 1 || p.MsgID == "" || !uuidRE.MatchString(p.MsgID) ||
			p.Domain == "" || p.RuleID == "" || p.SubjectNode == "" || p.SubjectAgent == "" || p.RepresentedAgent == "" ||
			p.AudienceNode == "" || p.DestinationAgent == "" || p.Operation == "" || p.MessageKind == "" ||
			p.Peer == "" || p.FromAgent == "" || p.ToAgent == "" || p.Issuer == "" ||
			!digestRE2.MatchString(p.ActionDigest) || !digestRE2.MatchString(p.LogicalDigest) ||
			p.Deadline == "" || p.MaxLifetimeSeconds < 0 || p.MaxLifetimeSeconds > 120 ||
			p.PayloadHash != "" && !digestRE2.MatchString(p.PayloadHash) {
			return fmt.Errorf("%w: preparing payload domain=%q rule=%q subn=%q suba=%q rep=%q aud=%q dst=%q op=%q kind=%q peer=%q from=%q to=%q iss=%q action=%q logical=%q deadline=%q max=%d msg=%q", ErrCorrupt, p.Domain, p.RuleID, p.SubjectNode, p.SubjectAgent, p.RepresentedAgent, p.AudienceNode, p.DestinationAgent, p.Operation, p.MessageKind, p.Peer, p.FromAgent, p.ToAgent, p.Issuer, p.ActionDigest, p.LogicalDigest, p.Deadline, p.MaxLifetimeSeconds, p.MsgID)
		}
		if _, err := ids.Parse(p.Deadline); err != nil || ids.Format(mustTime(p.Deadline)) != p.Deadline {
			return fmt.Errorf("%w: preparing deadline", ErrCorrupt)
		}
	case KindRetry:
		var p retryPayload
		if err := decode(&p); err != nil {
			return err
		}
		if err := checkCommon(p.RequestID, p.Attempt, p.State); err != nil {
			return err
		}
		if p.State != StatePreparing || p.Attempt < 2 || p.PreviousEntry == "" || !digestRE2.MatchString(p.PreviousEntry) || p.Reason == "" ||
			p.Deadline == "" || p.MaxLifetimeSeconds < 0 || p.MaxLifetimeSeconds > 120 {
			return fmt.Errorf("%w: retry payload", ErrCorrupt)
		}
		if _, err := ids.Parse(p.Deadline); err != nil || ids.Format(mustTime(p.Deadline)) != p.Deadline {
			return fmt.Errorf("%w: retry deadline", ErrCorrupt)
		}
	case KindRequested:
		var p requestedPayload
		if err := decode(&p); err != nil {
			return err
		}
		if err := checkCommon(p.RequestID, p.Attempt, p.State); err != nil {
			return err
		}
		if p.State != StateRequested || p.ChallengeID == "" || !digestRE2.MatchString(p.ChallengeDigest) ||
			p.IssueRequestDigest == "" || !digestRE2.MatchString(p.IssueRequestDigest) {
			return fmt.Errorf("%w: requested payload", ErrCorrupt)
		}
		if _, err := ids.Parse(p.ChallengeNotAfter); err != nil || ids.Format(mustTime(p.ChallengeNotAfter)) != p.ChallengeNotAfter {
			return fmt.Errorf("%w: requested challenge_not_after", ErrCorrupt)
		}
	case KindRefused, KindNotSent, KindUnresolved, KindUnknown:
		var p simplePayload
		if err := decode(&p); err != nil {
			return err
		}
		if err := checkCommon(p.RequestID, p.Attempt, p.State); err != nil {
			return err
		}
		if p.State != e.Kind {
			return fmt.Errorf("%w: state kind mismatch", ErrCorrupt)
		}
	case KindQueued:
		var p queuedPayload
		if err := decode(&p); err != nil {
			return err
		}
		if err := checkCommon(p.RequestID, p.Attempt, p.State); err != nil {
			return err
		}
		if p.State != StateQueued || !uuidRE.MatchString(p.CredentialID) || !digestRE2.MatchString(p.CredentialDigest) || p.CredentialNotAfter == "" || p.Deadline == "" {
			return fmt.Errorf("%w: queued payload", ErrCorrupt)
		}
		if _, err := ids.Parse(p.CredentialNotAfter); err != nil || ids.Format(mustTime(p.CredentialNotAfter)) != p.CredentialNotAfter {
			return fmt.Errorf("%w: queued credential_not_after", ErrCorrupt)
		}
		if _, err := ids.Parse(p.Deadline); err != nil || ids.Format(mustTime(p.Deadline)) != p.Deadline {
			return fmt.Errorf("%w: queued deadline", ErrCorrupt)
		}
	case KindAccepted, KindRejected, KindUndeliverable:
		// Accepted may be receipt-based or attestation-based; rejected and
		// undeliverable are receipt-based.
		var probe map[string]any
		if err := jcs.Unmarshal(e.Payload, &probe); err != nil {
			return fmt.Errorf("%w: final payload", ErrCorrupt)
		}
		if _, isAtt := probe["attestation_digest"]; isAtt && e.Kind == KindAccepted {
			var p attestationStatePayload
			if err := decode(&p); err != nil {
				return err
			}
			if err := checkCommon(p.RequestID, p.Attempt, p.State); err != nil {
				return err
			}
			if p.State != StateAccepted || p.AttestationResult != "admitted" || !digestRE2.MatchString(p.AttestationDigest) {
				return fmt.Errorf("%w: accepted attestation payload", ErrCorrupt)
			}
			if err := validateOptionalResolution(p.ResolutionAction, p.DetailDigest, p.EventTime, p.Reason); err != nil {
				return err
			}
		} else {
			var p receiptStatePayload
			if err := decode(&p); err != nil {
				return err
			}
			if err := checkCommon(p.RequestID, p.Attempt, p.State); err != nil {
				return err
			}
			if p.State != e.Kind || !digestRE2.MatchString(p.ReceiptDigest) {
				return fmt.Errorf("%w: receipt state payload", ErrCorrupt)
			}
		}
	case KindResolved:
		var p attestationStatePayload
		if err := decode(&p); err != nil {
			return err
		}
		if err := checkCommon(p.RequestID, p.Attempt, p.State); err != nil {
			return err
		}
		if p.State != StateResolvedNotAdmitted || p.AttestationResult != "not_admitted" || !digestRE2.MatchString(p.AttestationDigest) {
			return fmt.Errorf("%w: resolved payload", ErrCorrupt)
		}
		if err := validateOptionalResolution(p.ResolutionAction, p.DetailDigest, p.EventTime, p.Reason); err != nil {
			return err
		}
	case KindAbandoned, KindConflictClose:
		var p resolutionPayload
		if err := decode(&p); err != nil {
			return err
		}
		if err := checkCommon(p.RequestID, p.Attempt, p.State); err != nil {
			return err
		}
		if p.State != e.Kind || p.ResolutionAction == "" || !digestRE2.MatchString(p.DetailDigest) {
			return fmt.Errorf("%w: resolution payload", ErrCorrupt)
		}
		if _, err := ids.Parse(p.EventTime); err != nil || ids.Format(mustTime(p.EventTime)) != p.EventTime {
			return fmt.Errorf("%w: resolution event_time", ErrCorrupt)
		}
		if !delegationadminaudit.ValidReason(p.Reason) {
			return fmt.Errorf("%w: resolution reason", ErrCorrupt)
		}
	case KindAttestRequest:
		var p attestRequestPayload
		if err := decode(&p); err != nil {
			return err
		}
		if err := checkCommon(p.RequestID, p.Attempt, p.State); err != nil {
			return err
		}
		if p.State != StateAdmissionUnresolved || !digestRE2.MatchString(p.RequestDigest) {
			return fmt.Errorf("%w: attestation request payload", ErrCorrupt)
		}
	case KindEvidence:
		var p evidencePayload
		if err := decode(&p); err != nil {
			return err
		}
		if err := checkCommon(p.RequestID, p.Attempt, p.State); err != nil {
			return err
		}
		if !digestRE2.MatchString(p.Digest) || (p.EvidenceKind != "receipt" && p.EvidenceKind != "attestation") {
			return fmt.Errorf("%w: evidence payload", ErrCorrupt)
		}
		if err := validateOptionalResolution(p.ResolutionAction, p.DetailDigest, p.EventTime, p.Reason); err != nil {
			return err
		}
	case KindConflict:
		if e.Kind != KindConflict {
			return fmt.Errorf("%w: conflict kind", ErrCorrupt)
		}
		var p conflictPayload
		if err := decode(&p); err != nil {
			return err
		}
		if err := checkCommon(p.RequestID, p.Attempt, p.State); err != nil {
			return err
		}
		if err := validateOptionalResolution(p.ResolutionAction, p.DetailDigest, p.EventTime, p.Reason); err != nil {
			return err
		}
		if p.State != StateConflict || p.ReceiverNode == "" || !identity.ValidNodeID(p.ReceiverNode) ||
			!digestRE2.MatchString(p.ConflictBody.Digest) || p.ConflictBody.RequestID != p.RequestID ||
			p.ConflictBody.PriorState == "" || p.ConflictBody.EventTime == "" {
			return fmt.Errorf("%w: conflict payload", ErrCorrupt)
		}
		// ConflictBody may name the state before conflict; validate its own fields.
		if p.ConflictBody.RequestID != p.RequestID || !validState(p.ConflictBody.PriorState) {
			return fmt.Errorf("%w: conflict body", ErrCorrupt)
		}
		bodyRaw, err := delegationadminaudit.CanonicalConflictBody(p.ConflictBody)
		if err != nil {
			return fmt.Errorf("%w: conflict body: %v", ErrCorrupt, err)
		}
		bodyDigest := digestBytes(bodyRaw)
		wantEvent, wantRaw, err := delegationadminaudit.NewIntentConflictEvent(p.ReceiverNode,
			identity.Fingerprint(pub), p.ConflictBody)
		if err != nil {
			return fmt.Errorf("%w: conflict event: %v", ErrCorrupt, err)
		}
		stored, err := base64.StdEncoding.Strict().DecodeString(p.EventBytes)
		if err != nil || base64.StdEncoding.EncodeToString(stored) != p.EventBytes || !bytes.Equal(stored, wantRaw) {
			return fmt.Errorf("%w: conflict event bytes", ErrCorrupt)
		}
		ev, err := delegationadminaudit.ParseEvent(stored)
		if err != nil || ev.EventID != wantEvent.EventID || ev.EventTime != p.ConflictBody.EventTime ||
			ev.ActorKID != identity.Fingerprint(pub) || ev.DetailDigest != bodyDigest ||
			ev.ReceiverNode != p.ReceiverNode || ev.Kind != "integrity_failure" ||
			ev.Domain != "protected-delegation" || ev.Reason != "evidence_conflict" {
			return fmt.Errorf("%w: conflict event", ErrCorrupt)
		}
	default:
		if typed {
			return fmt.Errorf("%w: unknown entry kind %q", ErrCorrupt, e.Kind)
		}
	}
	return nil
}

func mustTime(s string) (t time.Time) {
	t, _ = ids.Parse(s)
	return t
}

// decodePayloadInto decodes typed payload or returns false for legacy entries.
func decodePayloadInto(e Entry, dst any) (bool, error) {
	typed, _, err := typedPayload(e)
	if err != nil {
		return false, err
	}
	if !typed {
		return false, nil
	}
	if err := jcs.Unmarshal(e.Payload, dst); err != nil {
		return false, fmt.Errorf("%w: typed payload", ErrCorrupt)
	}
	return true, nil
}

// entryIsTyped reports whether an entry carries the validated v:1 schema.
func entryIsTyped(e Entry) bool {
	typed, _, err := typedPayload(e)
	return err == nil && typed
}

// buildConflictPayload builds the canonical conflict entry payload from a
// conflict body, receiver node and signing node key.
func buildConflictPayloadWithResolution(requestID string, attempt int, body ConflictBody, receiverNode string, nodeKey ed25519.PrivateKey, reason, action, detail, eventTime string) (map[string]any, error) {
	pub := nodeKey.Public().(ed25519.PublicKey)
	_, raw, err := delegationadminaudit.NewIntentConflictEvent(receiverNode, identity.Fingerprint(pub), body)
	if err != nil {
		return nil, err
	}
	out := map[string]any{
		"v":             1,
		"request_id":    requestID,
		"attempt":       attempt,
		"state":         StateConflict,
		"conflict_body": body,
		"receiver_node": receiverNode,
		"event_bytes":   base64.StdEncoding.EncodeToString(raw),
	}
	if action != "" {
		out["reason"] = reason
		out["resolution_action"] = action
		out["detail_digest"] = detail
		out["event_time"] = eventTime
	}
	return out, nil
}

func buildConflictPayload(requestID string, attempt int, body ConflictBody, receiverNode string, nodeKey ed25519.PrivateKey) (map[string]any, error) {
	return buildConflictPayloadWithResolution(requestID, attempt, body, receiverNode, nodeKey, "", "", "", "")
}

// ConflictEntryEvent extracts and re-verifies the canonical event of a typed
// conflict payload. It returns (event, raw canonical bytes, body digest).
func ConflictEntryEvent(payload json.RawMessage, pub ed25519.PublicKey) (*delegationadminaudit.Event, []byte, string, error) {
	var p conflictPayload
	if err := jcs.Unmarshal(payload, &p); err != nil {
		return nil, nil, "", fmt.Errorf("%w: conflict payload", ErrCorrupt)
	}
	bodyRaw, err := delegationadminaudit.CanonicalConflictBody(p.ConflictBody)
	if err != nil {
		return nil, nil, "", fmt.Errorf("%w: conflict body", ErrCorrupt)
	}
	bodyDigest := digestBytes(bodyRaw)
	raw, err := base64.StdEncoding.Strict().DecodeString(p.EventBytes)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != p.EventBytes {
		return nil, nil, "", fmt.Errorf("%w: conflict event encoding", ErrCorrupt)
	}
	if _, _, err := delegationadminaudit.NewIntentConflictEvent(p.ReceiverNode, identity.Fingerprint(pub), p.ConflictBody); err != nil {
		return nil, nil, "", fmt.Errorf("%w: conflict event", ErrCorrupt)
	}
	ev, err := delegationadminaudit.ParseEvent(raw)
	if err != nil {
		return nil, nil, "", fmt.Errorf("%w: conflict event", ErrCorrupt)
	}
	return ev, raw, bodyDigest, nil
}

// ParseTypedEntry decodes one typed entry payload into its typed form. It is
// exposed for recovery and inspection.
func ParseTypedEntry(e Entry, pub ed25519.PublicKey) error {
	if err := validateTypedEntry(e, pub); err != nil {
		return fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	if !entryIsTyped(e) && e.Kind != KindConflict {
		return nil
	}
	return nil
}
