package delegationprovisioning

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strconv"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/ids"
)

// LifecycleEventID is the deterministic UUIDv7 event identifier for a manifest
// entry: the first 16 bytes of SHA-256 over
// "delegation-lifecycle-transition-v1\n<entry digest>", with the UUID version
// and variant bits set.
func LifecycleEventID(e Entry) (string, error) {
	d, err := e.Digest()
	if err != nil {
		return "", err
	}
	h := sha256.Sum256([]byte("delegation-lifecycle-transition-v1\n" + d))
	var b [16]byte
	copy(b[:], h[:16])
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func lifecycleStates(e Entry, prevKind ...Kind) (string, string) {
	switch e.Kind {
	case KindBegin:
		return string(ModeUnprovisioned), string(ModeProvisioning)
	case KindStoreCreated:
		return string(ModeProvisioning), string(ModeProvisioning)
	case KindEstablished:
		return string(ModeProvisioning), string(ModeNormal)
	case KindContainment:
		return string(ModeNormal), string(ModeContained)
	case KindContainmentReleased:
		return string(ModeContained), string(ModeReleased)
	case KindRetired:
		fromState := string(ModeNormal)
		if len(prevKind) > 0 && prevKind[0] == KindContainmentReleased {
			fromState = string(ModeReleased)
		}
		return fromState, string(ModeRetired)
	}
	return "", ""
}

// DeterministicLifecycleEvent builds the canonical lifecycle_transition admin
// audit event for a manifest entry from the entry's signed contents, including
// the truthful event_time captured when the transition was created. Its
// event_id is LifecycleEventID, its detail_digest is the entry digest and its
// from/to states reflect the lifecycle transition the entry records. The
// optional previous entry kind disambiguates retirement from normal mode and
// retirement from released mode.
func DeterministicLifecycleEvent(e Entry, prevKind ...Kind) (*delegationadminaudit.Event, error) {
	d, err := e.Digest()
	if err != nil {
		return nil, err
	}
	id, err := LifecycleEventID(e)
	if err != nil {
		return nil, err
	}
	fromState, toState := lifecycleStates(e, prevKind...)
	ev := &delegationadminaudit.Event{
		V: 1, Type: delegationadminaudit.EventType, EventID: id, EventTime: e.EventTime,
		ReceiverNode: e.NodeID, ActorKID: e.KeyID, Kind: "lifecycle_transition",
		Domain: "protected-delegation", FromState: fromState, ToState: toState,
		Reason: "manifest_append", DetailDigest: d,
	}
	if _, err := ev.Canonical(); err != nil {
		return nil, err
	}
	return ev, nil
}

// LifecycleEventAt builds the lifecycle_transition event for entries[index]
// using the preceding manifest entry to determine the from_state.
func LifecycleEventAt(entries []Entry, index int) (*delegationadminaudit.Event, error) {
	if index < 0 || index >= len(entries) {
		return nil, fmt.Errorf("%w: manifest entry index %d", ErrInvalid, index)
	}
	if index == 0 {
		return DeterministicLifecycleEvent(entries[index])
	}
	return DeterministicLifecycleEvent(entries[index], entries[index-1].Kind)
}

// PolicyInstallationEventID is the deterministic UUIDv7 event identifier of a
// policy_installation event (design section 5.3): the millisecond field is the
// policy issued_at and the remaining bits come from
// SHA-256("delegation-policy-admin-event-v1\n<domain>\n<node>\n<seq>\n<digest>").
func PolicyInstallationEventID(p *delegationpolicy.Policy, nodeID, policyDigest string) (string, error) {
	if p == nil {
		return "", ErrInvalid
	}
	at, err := ids.Parse(p.IssuedAt)
	if err != nil || at.IsZero() || ids.Format(at) != p.IssuedAt {
		return "", fmt.Errorf("%w: policy issued_at", ErrInvalid)
	}
	payload := "delegation-policy-admin-event-v1\n" +
		p.Domain + "\n" +
		nodeID + "\n" +
		strconv.FormatInt(p.Seq, 10) + "\n" +
		policyDigest
	sum := sha256.Sum256([]byte(payload))
	var b [16]byte
	var ms [8]byte
	binary.BigEndian.PutUint64(ms[:], uint64(at.UnixMilli()))
	copy(b[0:6], ms[2:8])
	copy(b[6:16], sum[0:10])
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// PolicyInstallationEvent builds the canonical policy_installation event for p
// with the section 5.3 formula.
func PolicyInstallationEvent(p *delegationpolicy.Policy, nodeID, actorKID, policyDigest string, reason string) (*delegationadminaudit.Event, error) {
	if p == nil {
		return nil, ErrInvalid
	}
	id, err := PolicyInstallationEventID(p, nodeID, policyDigest)
	if err != nil {
		return nil, err
	}
	if !delegationadminaudit.ValidReason(reason) {
		reason = "bootstrap"
	}
	ev := &delegationadminaudit.Event{
		V: 1, Type: delegationadminaudit.EventType, EventID: id, EventTime: p.IssuedAt,
		ReceiverNode: nodeID, ActorKID: actorKID, Kind: "policy_installation",
		Domain: p.Domain, PolicySeq: uint64(p.Seq), Reason: reason, DetailDigest: policyDigest,
	}
	if _, err := ev.Canonical(); err != nil {
		return nil, err
	}
	return ev, nil
}

// verifyLifecyclePrefix checks that the admin audit stream's
// lifecycle_transition events are exactly the deterministic events of a prefix
// of entries, in order. It returns how many entries are represented. Any
// extra, missing-by-id, order or byte disagreement wraps
// ErrStorageIntegrityFailure.
func verifyLifecyclePrefix(entries []Entry, records []delegationadminaudit.Record) (int, error) {
	var events []delegationadminaudit.Event
	for _, rec := range records {
		if rec.Event.Kind == "lifecycle_transition" {
			events = append(events, rec.Event)
		}
	}
	if len(events) > len(entries) {
		return 0, fmt.Errorf("%w: manifest has %d entries but admin audit has %d lifecycle_transition events",
			ErrStorageIntegrityFailure, len(entries), len(events))
	}
	for i := range events {
		want, err := LifecycleEventAt(entries, i)
		if err != nil {
			return 0, fmt.Errorf("%w: manifest entry %d: %v", ErrStorageIntegrityFailure, i+1, err)
		}
		wantRaw, err := want.Canonical()
		if err != nil {
			return 0, fmt.Errorf("%w: manifest entry %d event: %v", ErrStorageIntegrityFailure, i+1, err)
		}
		gotRaw, err := events[i].Canonical()
		if err != nil {
			return 0, fmt.Errorf("%w: lifecycle_transition event %d: %v", ErrStorageIntegrityFailure, i+1, err)
		}
		if !bytes.Equal(gotRaw, wantRaw) {
			return 0, fmt.Errorf("%w: lifecycle_transition event %d does not match manifest entry %d",
				ErrStorageIntegrityFailure, i+1, i+1)
		}
	}
	return len(events), nil
}

// VerifyLifecycleEvents checks that the admin audit stream's
// lifecycle_transition events correspond one to one, in order, to the manifest
// entries and carry exactly the deterministic event bytes for each entry.
// Other admin event kinds are ignored. Any count, order, id, digest or byte
// disagreement is storage_integrity_failure.
func VerifyLifecycleEvents(entries []Entry, records []delegationadminaudit.Record) error {
	n, err := verifyLifecyclePrefix(entries, records)
	if err != nil {
		return err
	}
	if n != len(entries) {
		return fmt.Errorf("%w: manifest has %d entries but admin audit has %d lifecycle_transition events",
			ErrStorageIntegrityFailure, len(entries), n)
	}
	return nil
}

// VerifyPolicyInstallationEvent checks that the admin audit stream contains the
// exact policy_installation event for p and its digest.
func VerifyPolicyInstallationEvent(records []delegationadminaudit.Record, p *delegationpolicy.Policy, nodeID, actorKID, policyDigest string) error {
	if p == nil {
		return fmt.Errorf("%w: missing installed policy for audit check", ErrStorageIntegrityFailure)
	}
	want, err := PolicyInstallationEvent(p, nodeID, actorKID, policyDigest, "bootstrap")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrStorageIntegrityFailure, err)
	}
	wantDigest, err := want.Digest()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrStorageIntegrityFailure, err)
	}
	found := false
	for _, rec := range records {
		if rec.Event.Kind != "policy_installation" {
			continue
		}
		d, derr := rec.Event.Digest()
		if derr != nil {
			return fmt.Errorf("%w: policy_installation event digest", ErrStorageIntegrityFailure)
		}
		if rec.Event.EventID == want.EventID {
			if d != wantDigest || rec.Event.DetailDigest != policyDigest || rec.Event.PolicySeq != uint64(p.Seq) {
				return fmt.Errorf("%w: policy_installation event does not match policy seq %d", ErrStorageIntegrityFailure, p.Seq)
			}
			found = true
		} else if rec.Event.PolicySeq == uint64(p.Seq) {
			return fmt.Errorf("%w: unexpected policy_installation event for seq %d", ErrStorageIntegrityFailure, p.Seq)
		}
	}
	if !found {
		return fmt.Errorf("%w: policy_installation event for seq %d is missing", ErrStorageIntegrityFailure, p.Seq)
	}
	return nil
}

func readAdminAuditRecords(opts StoreOptions) ([]delegationadminaudit.Record, error) {
	dir, cp := storePaths(opts.DataDir, StoreAdminAudit)
	records, err := delegationadminaudit.Inspect(dir, cp, opts.NodeKey)
	if err != nil {
		return nil, err
	}
	return records, nil
}

// verifyAdminAuditLifecycle performs the event cross-check read-only. The
// admin audit store is part of every role's intended inventory, so missing or
// incomplete audit storage is a storage integrity failure rather than a reason
// to skip lifecycle verification.
func verifyAdminAuditLifecycle(m *Manifest, opts StoreOptions) ([]delegationadminaudit.Record, error) {
	dir, cp := storePaths(opts.DataDir, StoreAdminAudit)
	if !lstatExists(dir) || !lstatExists(cp) {
		return nil, fmt.Errorf("%w: missing admin audit store", ErrStorageIntegrityFailure)
	}
	records, err := delegationadminaudit.Inspect(dir, cp, opts.NodeKey)
	if err != nil {
		return nil, fmt.Errorf("%w: admin audit: %w", ErrStorageIntegrityFailure, err)
	}
	if err := VerifyLifecycleEvents(m.entries, records); err != nil {
		return nil, err
	}
	return records, nil
}
