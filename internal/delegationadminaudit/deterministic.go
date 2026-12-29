package delegationadminaudit

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// deterministicUUIDv7 builds the UUIDv7 used by deterministic administrative
// event identifiers: the 48-bit Unix millisecond field comes from at and the
// remaining bytes come from the SHA-256 of payload, with the RFC 9562 version
// and variant bits set.
func deterministicUUIDv7(at time.Time, payload string) string {
	sum := sha256.Sum256([]byte(payload))
	var b [16]byte
	var ms [8]byte
	binary.BigEndian.PutUint64(ms[:], uint64(at.UnixMilli()))
	copy(b[0:6], ms[2:8])
	copy(b[6:16], sum[0:10])
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func parseEventTime(field, s string) (time.Time, error) {
	t, err := ids.Parse(s)
	if err != nil || t.IsZero() || ids.Format(t) != s {
		return time.Time{}, invalid(field)
	}
	return t, nil
}

// PolicyInstallationEventID returns the deterministic UUIDv7 event identifier
// for a policy_installation event (design section 5.3): the millisecond field
// is the policy issued_at and the remaining bits come from SHA-256 of
// "delegation-policy-admin-event-v1\n<domain>\n<node>\n<seq>\n<digest>".
func PolicyInstallationEventID(domain, nodeID string, seq uint64, issuedAt, policyDigest string) (string, error) {
	if !validText(domain) || !identity.ValidNodeID(nodeID) || seq == 0 || seq >= 1<<53 || !digestRE.MatchString(policyDigest) {
		return "", invalid("policy installation event identity")
	}
	at, err := parseEventTime("issued_at", issuedAt)
	if err != nil {
		return "", err
	}
	payload := "delegation-policy-admin-event-v1\n" +
		domain + "\n" +
		nodeID + "\n" +
		strconv.FormatUint(seq, 10) + "\n" +
		policyDigest
	return deterministicUUIDv7(at, payload), nil
}

// NewPolicyInstallationEvent builds the canonical policy_installation event.
func NewPolicyInstallationEvent(domain, nodeID, actorKID, issuedAt string, seq uint64, policyDigest, reason string) (*Event, error) {
	if !kidRE.MatchString(actorKID) || !ValidReason(reason) {
		return nil, invalid("policy installation event fields")
	}
	id, err := PolicyInstallationEventID(domain, nodeID, seq, issuedAt, policyDigest)
	if err != nil {
		return nil, err
	}
	ev := &Event{
		V: 1, Type: EventType, EventID: id, EventTime: issuedAt,
		ReceiverNode: nodeID, ActorKID: actorKID, Kind: "policy_installation",
		Domain: domain, PolicySeq: seq, Reason: reason, DetailDigest: policyDigest,
	}
	if _, err := ev.Canonical(); err != nil {
		return nil, err
	}
	return ev, nil
}

// StorageRecoveryEventID returns the deterministic UUIDv7 event identifier of
// a storage_recovery event (design section 5.2). The millisecond field is
// eventTime and the remaining bits come from SHA-256 of
// "delegation-storage-recovery-v1\n<node>\n<store>\n<to seq>\n<to digest>".
func StorageRecoveryEventID(nodeID, store string, toSeq uint64, toDigest, eventTime string) (string, error) {
	if !identity.ValidNodeID(nodeID) || !validText(store) || toSeq >= 1<<53 || !digestRE.MatchString(toDigest) {
		return "", invalid("storage recovery event identity")
	}
	at, err := parseEventTime("event_time", eventTime)
	if err != nil {
		return "", err
	}
	payload := "delegation-storage-recovery-v1\n" +
		nodeID + "\n" +
		store + "\n" +
		strconv.FormatUint(toSeq, 10) + "\n" +
		toDigest
	return deterministicUUIDv7(at, payload), nil
}

// NewStorageRecoveryEvent builds the canonical storage_recovery event.
func NewStorageRecoveryEvent(nodeID, actorKID, store string, toSeq uint64, toDigest, eventTime, reason string) (*Event, error) {
	if !kidRE.MatchString(actorKID) || !ValidReason(reason) {
		return nil, invalid("storage recovery event fields")
	}
	id, err := StorageRecoveryEventID(nodeID, store, toSeq, toDigest, eventTime)
	if err != nil {
		return nil, err
	}
	ev := &Event{
		V: 1, Type: EventType, EventID: id, EventTime: eventTime,
		ReceiverNode: nodeID, ActorKID: actorKID, Kind: "storage_recovery",
		Domain: "protected-delegation", Reason: reason, DetailDigest: toDigest,
	}
	if _, err := ev.Canonical(); err != nil {
		return nil, err
	}
	return ev, nil
}

// NewIntegrityFailureEvent builds a deterministic integrity_failure event.
// The seed is stable across retries of the same failed operation so a crash
// followed by recovery appends at most one event.
func NewIntegrityFailureEvent(nodeID, actorKID, domain, reason, detail, eventTime, seed string) (*Event, error) {
	if !kidRE.MatchString(actorKID) || !ValidReason(reason) || !validText(domain) ||
		!digestRE.MatchString(detail) || !identity.ValidNodeID(nodeID) {
		return nil, invalid("integrity failure event fields")
	}
	at, err := parseEventTime("event_time", eventTime)
	if err != nil {
		return nil, err
	}
	id := deterministicUUIDv7(at, "delegation-integrity-failure-v1\n"+seed)
	ev := &Event{
		V: 1, Type: EventType, EventID: id, EventTime: eventTime,
		ReceiverNode: nodeID, ActorKID: actorKID, Kind: "integrity_failure",
		Domain: domain, Reason: reason, DetailDigest: detail,
	}
	if _, err := ev.Canonical(); err != nil {
		return nil, err
	}
	return ev, nil
}

// NewIntegrityFailureEventAt builds an integrity_failure event with the given
// explicit event ID and time, used when the caller has already captured the
// deterministic bytes in a pending record.
func NewIntegrityFailureEventAt(nodeID, actorKID, domain, reason, detail, eventTime, eventID string) (*Event, error) {
	if !kidRE.MatchString(actorKID) || !ValidReason(reason) || !validText(domain) ||
		!digestRE.MatchString(detail) || !identity.ValidNodeID(nodeID) {
		return nil, invalid("integrity failure event fields")
	}
	if _, err := parseEventTime("event_time", eventTime); err != nil {
		return nil, err
	}
	if !validID(eventID) {
		return nil, invalid("event_id")
	}
	ev := &Event{
		V: 1, Type: EventType, EventID: eventID, EventTime: eventTime,
		ReceiverNode: nodeID, ActorKID: actorKID, Kind: "integrity_failure",
		Domain: domain, Reason: reason, DetailDigest: detail,
	}
	if _, err := ev.Canonical(); err != nil {
		return nil, err
	}
	return ev, nil
}

// CredentialIssuanceEventID returns the deterministic UUIDv7 event identifier
// of a credential_issuance event. The identifier is derived from the
// credential id and the event time.
func CredentialIssuanceEventID(credentialID, eventTime string) (string, error) {
	if !validID(credentialID) {
		return "", invalid("credential issuance event identity")
	}
	at, err := parseEventTime("event_time", eventTime)
	if err != nil {
		return "", err
	}
	return deterministicUUIDv7(at, "delegation-credential-issuance-v1\n"+credentialID), nil
}

// NewCredentialIssuanceEvent builds the canonical credential_issuance event.
func NewCredentialIssuanceEvent(nodeID, actorKID, domain, subjectNode, subjectAgent, credentialID, detailDigest, eventTime, reason string) (*Event, error) {
	if !kidRE.MatchString(actorKID) || !ValidReason(reason) || !validText(domain) ||
		!identity.ValidNodeID(nodeID) || !identity.ValidNodeID(subjectNode) ||
		!identity.ValidAgentName(subjectAgent) || !digestRE.MatchString(detailDigest) {
		return nil, invalid("credential issuance event fields")
	}
	id, err := CredentialIssuanceEventID(credentialID, eventTime)
	if err != nil {
		return nil, err
	}
	ev := &Event{
		V: 1, Type: EventType, EventID: id, EventTime: eventTime,
		ReceiverNode: nodeID, ActorKID: actorKID, Kind: "credential_issuance",
		Domain: domain, SubjectNode: subjectNode, SubjectAgent: subjectAgent,
		CredentialID: credentialID, Reason: reason, DetailDigest: detailDigest,
	}
	if _, err := ev.Canonical(); err != nil {
		return nil, err
	}
	return ev, nil
}

// CredentialRevocationEventID returns the deterministic UUIDv7 event identifier
// of a credential_revocation event derived from the committed status journal
// entry digest.
func CredentialRevocationEventID(statusEntryDigest, eventTime string) (string, error) {
	if !digestRE.MatchString(statusEntryDigest) {
		return "", invalid("credential revocation event identity")
	}
	at, err := parseEventTime("event_time", eventTime)
	if err != nil {
		return "", err
	}
	return deterministicUUIDv7(at, "delegation-credential-revocation-v1\n"+statusEntryDigest), nil
}

// NewCredentialRevocationEvent builds the canonical credential_revocation event.
func NewCredentialRevocationEvent(nodeID, actorKID, domain, subjectNode, subjectAgent, credentialID, statusEntryDigest, eventTime, reason string) (*Event, error) {
	if !kidRE.MatchString(actorKID) || !ValidReason(reason) || !validText(domain) ||
		!identity.ValidNodeID(nodeID) || !identity.ValidNodeID(subjectNode) ||
		!identity.ValidAgentName(subjectAgent) || !digestRE.MatchString(statusEntryDigest) {
		return nil, invalid("credential revocation event fields")
	}
	id, err := CredentialRevocationEventID(statusEntryDigest, eventTime)
	if err != nil {
		return nil, err
	}
	ev := &Event{
		V: 1, Type: EventType, EventID: id, EventTime: eventTime,
		ReceiverNode: nodeID, ActorKID: actorKID, Kind: "credential_revocation",
		Domain: domain, SubjectNode: subjectNode, SubjectAgent: subjectAgent,
		CredentialID: credentialID, Reason: reason, DetailDigest: statusEntryDigest,
	}
	if _, err := ev.Canonical(); err != nil {
		return nil, err
	}
	return ev, nil
}

// validStoreIdentity accepts an opaque status store identity: either the
// digest produced by StatusStoreIdentity or a legacy short identity string.
// It deliberately does not apply the 128-byte component text limit to a
// composite; callers building an identity from components validate each
// component through StatusStoreIdentity.
func validStoreIdentity(s string) bool {
	return len(s) > 0 && len(s) <= 2048 && utf8.ValidString(s) &&
		strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

// StatusStoreIdentity returns the unambiguous canonical digest identity of one
// status store configuration. Domain and rule_id are validated individually
// with their own 128-byte limits, so long but valid policy identifiers do not
// overflow a composite string check.
func StatusStoreIdentity(domain, issuer, ruleID, statusNode, statusKID string) (string, error) {
	if !validText(domain) || !validText(ruleID) || !identity.ValidNodeID(issuer) ||
		!identity.ValidNodeID(statusNode) || !kidRE.MatchString(statusKID) {
		return "", invalid("status store identity")
	}
	raw, err := jcs.Marshal(struct {
		Domain     string `json:"domain"`
		Issuer     string `json:"issuer"`
		RuleID     string `json:"rule_id"`
		StatusNode string `json:"status_node"`
		StatusKID  string `json:"status_kid"`
	}{domain, issuer, ruleID, statusNode, statusKID})
	if err != nil {
		return "", invalid("status store identity")
	}
	return digest(raw), nil
}

// StatusChangeEventID returns the deterministic UUIDv7 event identifier of an
// operator status_change event (design section 11.2): the identifier derives
// from the status store identity, the policy sequence, the mutation kind and
// the detail digest, independent of eventTime, so repeated operator toggles
// have distinct identities and a retry regenerates the same event id.
func StatusChangeEventID(store string, policySeq uint64, kind, detailDigest, eventTime string) (string, error) {
	if !validStoreIdentity(store) || policySeq >= 1<<53 || !ValidReason(kind) || !digestRE.MatchString(detailDigest) {
		return "", invalid("status change event identity")
	}
	if _, err := parseEventTime("event_time", eventTime); err != nil {
		return "", err
	}
	payload := "delegation-status-admin-event-v1\n" +
		store + "\n" + strconv.FormatUint(policySeq, 10) + "\n" + kind + "\n" + detailDigest
	return deterministicUUIDv7(time.Unix(0, 0).UTC(), payload), nil
}

// AutomaticStatusChangeEventID returns the deterministic UUIDv7 event
// identifier of an automatic status mutation (design sections 5.2 and 11.2):
// the identifier derives only from the status store identity, the policy
// sequence and the kind, separate from operator toggle identities.
func AutomaticStatusChangeEventID(store string, policySeq uint64, kind, eventTime string) (string, error) {
	if !validStoreIdentity(store) || policySeq >= 1<<53 || !ValidReason(kind) {
		return "", invalid("automatic status change event identity")
	}
	if _, err := parseEventTime("event_time", eventTime); err != nil {
		return "", err
	}
	payload := "delegation-status-auto-event-v1\n" +
		store + "\n" + strconv.FormatUint(policySeq, 10) + "\n" + kind
	return deterministicUUIDv7(time.Unix(0, 0).UTC(), payload), nil
}

func newStatusChangeEvent(nodeID, actorKID, domain, subjectNode, subjectAgent, store, reason string, policySeq uint64, detailDigest, eventTime, id string, err error) (*Event, error) {
	if err != nil {
		return nil, err
	}
	ev := &Event{
		V: 1, Type: EventType, EventID: id, EventTime: eventTime,
		ReceiverNode: nodeID, ActorKID: actorKID, Kind: "status_change",
		Domain: domain, SubjectNode: subjectNode, SubjectAgent: subjectAgent,
		PolicySeq: policySeq, Reason: reason, DetailDigest: detailDigest,
	}
	if _, err := ev.Canonical(); err != nil {
		return nil, err
	}
	return ev, nil
}

func validateStatusChangeEventFields(nodeID, actorKID, domain, subjectNode, subjectAgent, store, reason string, policySeq uint64, detailDigest string) error {
	if !kidRE.MatchString(actorKID) || !ValidReason(reason) || !validText(domain) ||
		!identity.ValidNodeID(nodeID) || !digestRE.MatchString(detailDigest) {
		return invalid("status change event fields")
	}
	if subjectNode != "" && !identity.ValidNodeID(subjectNode) || subjectAgent != "" && !identity.ValidAgentName(subjectAgent) {
		return invalid("status change subject fields")
	}
	if !validStoreIdentity(store) || policySeq >= 1<<53 {
		return invalid("status change event identity")
	}
	return nil
}

// NewStatusChangeEvent builds the canonical operator status_change event.
func NewStatusChangeEvent(nodeID, actorKID, domain, subjectNode, subjectAgent, store, reason string, policySeq uint64, detailDigest, eventTime string) (*Event, error) {
	if err := validateStatusChangeEventFields(nodeID, actorKID, domain, subjectNode, subjectAgent, store, reason, policySeq, detailDigest); err != nil {
		return nil, err
	}
	id, err := StatusChangeEventID(store, policySeq, reason, detailDigest, eventTime)
	if err != nil {
		return nil, err
	}
	return newStatusChangeEvent(nodeID, actorKID, domain, subjectNode, subjectAgent, store, reason, policySeq, detailDigest, eventTime, id, nil)
}

// NewAutomaticStatusChangeEvent builds the canonical automatic status_change
// event for normal-mode P6 SetHeads and SetRuleEnabled(false) mutations.
func NewAutomaticStatusChangeEvent(nodeID, actorKID, domain, subjectNode, subjectAgent, store, reason string, policySeq uint64, detailDigest, eventTime string) (*Event, error) {
	if err := validateStatusChangeEventFields(nodeID, actorKID, domain, subjectNode, subjectAgent, store, reason, policySeq, detailDigest); err != nil {
		return nil, err
	}
	id, err := AutomaticStatusChangeEventID(store, policySeq, reason, eventTime)
	if err != nil {
		return nil, err
	}
	return newStatusChangeEvent(nodeID, actorKID, domain, subjectNode, subjectAgent, store, reason, policySeq, detailDigest, eventTime, id, nil)
}

// IntentConflictBody is the canonical body of one intent evidence conflict.
// Its JCS bytes are the detail digest of the integrity_failure event stored
// in the conflict entry.
type IntentConflictBody struct {
	RequestID  string `json:"request_id"`
	Digest     string `json:"digest"`
	PriorState string `json:"prior_state"`
	EventTime  string `json:"event_time"`
}

// CanonicalConflictBody validates and JCS-encodes the conflict body.
func CanonicalConflictBody(b IntentConflictBody) ([]byte, error) {
	if !validID(b.RequestID) || !digestRE.MatchString(b.Digest) || !validText(b.PriorState) {
		return nil, invalid("intent conflict body")
	}
	if _, err := parseEventTime("event_time", b.EventTime); err != nil {
		return nil, err
	}
	raw, err := jcs.Marshal(b)
	if err != nil {
		return nil, invalid("intent conflict body encoding")
	}
	return raw, nil
}

// IntentConflictBodyDigest returns the sha256 digest of the canonical body.
func IntentConflictBodyDigest(b IntentConflictBody) (string, error) {
	raw, err := CanonicalConflictBody(b)
	if err != nil {
		return "", err
	}
	return digest(raw), nil
}

// IntentConflictEventID returns the deterministic UUIDv7 identifier of an
// intent evidence conflict integrity_failure event. The millisecond field is
// eventTime and the remaining bits come from the SHA-256 of
// "delegation-intent-conflict-v1\n<request_id>\n<digest>".
func IntentConflictEventID(requestID, digestValue, eventTime string) (string, error) {
	if !validID(requestID) || !digestRE.MatchString(digestValue) {
		return "", invalid("intent conflict event identity")
	}
	at, err := parseEventTime("event_time", eventTime)
	if err != nil {
		return "", err
	}
	return deterministicUUIDv7(at, "delegation-intent-conflict-v1\n"+requestID+"\n"+digestValue), nil
}

// NewIntentConflictEvent builds the canonical integrity_failure event for an
// intent evidence conflict from its body. Its complete canonical bytes are
// stored in the conflict intent entry so publication never depends on current
// configuration.
func NewIntentConflictEvent(nodeID, actorKID string, body IntentConflictBody) (*Event, []byte, error) {
	bodyRaw, err := CanonicalConflictBody(body)
	if err != nil {
		return nil, nil, err
	}
	if !identity.ValidNodeID(nodeID) || !kidRE.MatchString(actorKID) {
		return nil, nil, invalid("intent conflict event fields")
	}
	id, err := IntentConflictEventID(body.RequestID, body.Digest, body.EventTime)
	if err != nil {
		return nil, nil, err
	}
	e := &Event{
		V: 1, Type: EventType, EventID: id, EventTime: body.EventTime,
		ReceiverNode: nodeID, ActorKID: actorKID, Kind: "integrity_failure",
		Domain: "protected-delegation", Reason: "evidence_conflict",
		DetailDigest: digest(bodyRaw),
	}
	raw, err := e.Canonical()
	if err != nil {
		return nil, nil, err
	}
	return e, raw, nil
}

// SendResolutionEventID returns the deterministic UUIDv7 identifier of one
// send_resolution event (abandon, resolve or close).
func SendResolutionEventID(requestID, resolution, detailDigest, eventTime string) (string, error) {
	if !validID(requestID) || !validText(resolution) || !digestRE.MatchString(detailDigest) {
		return "", invalid("send resolution event identity")
	}
	at, err := parseEventTime("event_time", eventTime)
	if err != nil {
		return "", err
	}
	return deterministicUUIDv7(at, "delegation-send-resolution-v1\n"+requestID+"\n"+resolution+"\n"+detailDigest), nil
}

// NewSendResolutionEvent builds the canonical send_resolution event for an
// abandon, resolve or close of a sender intent.
func NewSendResolutionEvent(nodeID, actorKID, requestID, resolution, detailDigest, eventTime, reason string) (*Event, []byte, error) {
	if !identity.ValidNodeID(nodeID) || !kidRE.MatchString(actorKID) || !ValidReason(reason) ||
		!digestRE.MatchString(detailDigest) || !validText(resolution) {
		return nil, nil, invalid("send resolution event fields")
	}
	id, err := SendResolutionEventID(requestID, resolution, detailDigest, eventTime)
	if err != nil {
		return nil, nil, err
	}
	e := &Event{
		V: 1, Type: EventType, EventID: id, EventTime: eventTime,
		ReceiverNode: nodeID, ActorKID: actorKID, Kind: "send_resolution",
		Domain: "protected-delegation", Reason: reason, DetailDigest: detailDigest,
	}
	raw, err := e.Canonical()
	if err != nil {
		return nil, nil, err
	}
	return e, raw, nil
}
