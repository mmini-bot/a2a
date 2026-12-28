package delegationadminaudit

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strconv"
	"time"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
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
