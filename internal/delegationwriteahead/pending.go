// Package delegationwriteahead implements the node-signed pending records of
// Stage 4.1 operator enablement section 5.1. A pending record is written and
// synced before an administrative mutation, carries the canonical audit event
// bytes and a typed locator naming the durable mutation, and is removed only
// after the event is appended.
package delegationwriteahead

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/secretfile"
)

const (
	Version = 1
	// maxPendingBytes bounds every pending record read or written. The largest
	// supported atomic mutation is a protection change: MaxChangeBytes is
	// 16 KiB and one canonical rule is at least 118 bytes, so a change carries
	// at most 138 rules and at most 2*138+1 = 277 transitions when two
	// disjoint rule sets are compared. Each transition event is at most
	// delegationadminaudit.MaxEventBytes (8 KiB), or 10924 bytes base64, so
	// 277 events plus JCS framing stay below 4 MiB.
	maxPendingBytes   = 4 << 20
	LocatorLifecycle  = "lifecycle_transition"
	LocatorPolicy     = "policy_installation"
	LocatorRecovery   = "storage_recovery"
	LocatorIssuance   = "issuance"
	LocatorActivation = "activation"
	LocatorProtection = "protection_apply"
	LocatorStatus     = "status"
)

var (
	ErrStorageIntegrityFailure = errors.New("storage_integrity_failure")
	ErrUnsupportedLocator      = errors.New("unsupported pending locator")
	digestRE                   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	kidRE                      = regexp.MustCompile(`^sha256:[0-9a-f]{32}$`)
	storeRE                    = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
)

// AdminPendingDir returns the pending administrative operation directory.
func AdminPendingDir(dataDir string) string {
	return filepath.Join(dataDir, "protected", "admin-pending")
}

// Path returns the pending record path for eventID under dataDir.
func Path(dataDir, eventID string) string {
	return filepath.Join(AdminPendingDir(dataDir), eventID+".json")
}

// Locator names the durable mutation a pending audit event belongs to.
type Locator struct {
	Type               string                  `json:"type"`
	Kind               string                  `json:"kind"`
	Sequence           int64                   `json:"sequence"`
	Prev               string                  `json:"prev"`
	EntryDigest        string                  `json:"entry_digest"`
	PolicySeq          uint64                  `json:"policy_seq"`
	PolicyDigest       string                  `json:"policy_digest"`
	Store              string                  `json:"store,omitempty"`
	FromSeq            uint64                  `json:"from_seq,omitempty"`
	FromDigest         string                  `json:"from_digest,omitempty"`
	ToSeq              uint64                  `json:"to_seq,omitempty"`
	ToDigest           string                  `json:"to_digest,omitempty"`
	RequestID          string                  `json:"request_id,omitempty"`
	Fingerprint        string                  `json:"fingerprint,omitempty"`
	ApprovalBytes      string                  `json:"approval_bytes,omitempty"`
	Journals           []RecoveryJournalTarget `json:"journals,omitempty"`
	ProtectionRevision uint64                  `json:"protection_revision,omitempty"`
	ProtectionDigest   string                  `json:"protection_digest,omitempty"`
}

// RecoveryJournalTarget names one journal of a multi-journal store (the
// admission store's admission, rejection and outcome journals) and the
// checkpoint/head target recorded for it by a storage_recovery pending record.
type RecoveryJournalTarget struct {
	Journal    string `json:"journal"`
	FromSeq    uint64 `json:"from_seq"`
	FromDigest string `json:"from_digest"`
	ToSeq      uint64 `json:"to_seq"`
	ToDigest   string `json:"to_digest"`
}

// Record is the on-disk node-signed pending record. AdditionalEvents carries
// the canonical base64 event bytes of any further events that belong to the
// same atomic mutation (for example caller activation's key_rotation event).
type Record struct {
	V                int      `json:"v"`
	EventID          string   `json:"event_id"`
	EventBytes       string   `json:"event_bytes"`
	AdditionalEvents []string `json:"additional_events,omitempty"`
	Locator          Locator  `json:"locator"`
	KeyID            string   `json:"key_id"`
	Sig              string   `json:"sig"`
}

type unsignedRecord struct {
	V                int      `json:"v"`
	EventID          string   `json:"event_id"`
	EventBytes       string   `json:"event_bytes"`
	AdditionalEvents []string `json:"additional_events,omitempty"`
	Locator          Locator  `json:"locator"`
	KeyID            string   `json:"key_id"`
}

// PendingEvent is one decoded canonical event carried by a pending record.
type PendingEvent struct {
	Event  *delegationadminaudit.Event
	Raw    []byte
	Digest string
}

// Pending is a decoded, verified pending record. Event/Raw/Digest name the
// primary event; Events lists every event carried by the record, primary first.
type Pending struct {
	Path   string
	Record Record
	Event  *delegationadminaudit.Event
	Raw    []byte
	Digest string
	Events []PendingEvent
}

func validLifecycleKind(kind string) bool {
	switch kind {
	case "begin", "store_created", "established", "containment", "containment_released", "retired":
		return true
	}
	return false
}

// ValidateLocator verifies that loc binds ev to a supported mutation type.
func ValidateLocator(loc Locator, ev *delegationadminaudit.Event) error {
	return ValidateLocatorEvents(loc, []*delegationadminaudit.Event{ev})
}

// ValidateLocatorEvents verifies that loc binds the complete ordered event set
// of one pending record to a supported mutation type.
func ValidateLocatorEvents(loc Locator, events []*delegationadminaudit.Event) error {
	if len(events) == 0 || events[0] == nil {
		return fmt.Errorf("%w: pending locator requires event", ErrStorageIntegrityFailure)
	}
	ev := events[0]
	if loc.Type != LocatorActivation && loc.ApprovalBytes != "" {
		return fmt.Errorf("%w: invalid pending locator approval bytes", ErrStorageIntegrityFailure)
	}
	if loc.Type != LocatorProtection && (loc.ProtectionRevision != 0 || loc.ProtectionDigest != "") {
		return fmt.Errorf("%w: invalid pending locator protection fields", ErrStorageIntegrityFailure)
	}
	noExtra := func(allowStore, allowRecovery, allowRequest, allowFingerprint bool) bool {
		if !allowStore && loc.Store != "" {
			return false
		}
		if !allowRecovery && (loc.FromSeq != 0 || loc.FromDigest != "" || loc.ToSeq != 0 || loc.ToDigest != "") {
			return false
		}
		if !allowRequest && loc.RequestID != "" {
			return false
		}
		if !allowFingerprint && loc.Fingerprint != "" {
			return false
		}
		return true
	}
	switch loc.Type {
	case LocatorLifecycle:
		if ev.Kind != "lifecycle_transition" || !validLifecycleKind(loc.Kind) ||
			loc.Sequence < 1 || !digestRE.MatchString(loc.Prev) || !digestRE.MatchString(loc.EntryDigest) ||
			loc.PolicySeq != 0 || loc.PolicyDigest != "" || ev.DetailDigest != loc.EntryDigest ||
			!noExtra(false, false, false, false) {
			return fmt.Errorf("%w: invalid lifecycle pending locator", ErrStorageIntegrityFailure)
		}
	case LocatorPolicy:
		if loc.Kind != "policy_installation" || loc.Sequence != 0 || loc.Prev != "" ||
			loc.EntryDigest != "" || loc.PolicySeq == 0 || !digestRE.MatchString(loc.PolicyDigest) ||
			ev.Kind != "policy_installation" || ev.PolicySeq != loc.PolicySeq || ev.DetailDigest != loc.PolicyDigest ||
			!noExtra(false, false, false, false) {
			return fmt.Errorf("%w: invalid policy pending locator", ErrStorageIntegrityFailure)
		}
		want, err := delegationadminaudit.PolicyInstallationEventID(ev.Domain, ev.ReceiverNode, loc.PolicySeq, ev.EventTime, loc.PolicyDigest)
		if err != nil || want != ev.EventID {
			return fmt.Errorf("%w: policy pending event id does not match locator", ErrStorageIntegrityFailure)
		}
	case LocatorRecovery:
		if ev.Kind != "storage_recovery" || ev.Reason != "startup_recovery" ||
			!storeRE.MatchString(loc.Store) || loc.FromSeq > loc.ToSeq || loc.ToSeq >= 1<<53 ||
			!digestRE.MatchString(loc.FromDigest) || !digestRE.MatchString(loc.ToDigest) ||
			ev.DetailDigest != loc.ToDigest || ev.PolicySeq != 0 ||
			loc.Kind != "" || loc.Sequence != 0 || loc.Prev != "" || loc.EntryDigest != "" ||
			loc.PolicySeq != 0 || loc.PolicyDigest != "" || loc.RequestID != "" || loc.Fingerprint != "" {
			return fmt.Errorf("%w: invalid storage_recovery pending locator", ErrStorageIntegrityFailure)
		}
		if len(loc.Journals) > 0 {
			if loc.Store != "admission" || len(loc.Journals) != 4 {
				return fmt.Errorf("%w: invalid storage_recovery journal targets", ErrStorageIntegrityFailure)
			}
			seen := map[string]bool{}
			for _, j := range loc.Journals {
				switch j.Journal {
				case "admission", "rejection", "outcome", "fence":
				default:
					return fmt.Errorf("%w: invalid storage_recovery journal name", ErrStorageIntegrityFailure)
				}
				if seen[j.Journal] || j.FromSeq > j.ToSeq || j.ToSeq >= 1<<53 ||
					!digestRE.MatchString(j.FromDigest) || !digestRE.MatchString(j.ToDigest) {
					return fmt.Errorf("%w: invalid storage_recovery journal target", ErrStorageIntegrityFailure)
				}
				seen[j.Journal] = true
			}
		}
		want, err := delegationadminaudit.StorageRecoveryEventID(ev.ReceiverNode, loc.Store, loc.ToSeq, loc.ToDigest, ev.EventTime)
		if err != nil || want != ev.EventID {
			return fmt.Errorf("%w: storage_recovery pending event id does not match locator", ErrStorageIntegrityFailure)
		}
	case LocatorIssuance:
		if ev.Kind != "credential_issuance" || loc.RequestID == "" ||
			ids.ValidateUUIDv7(loc.RequestID) != nil || strings.ToLower(loc.RequestID) != loc.RequestID ||
			loc.Kind != "" && loc.Kind != "credential_issuance" ||
			loc.Sequence != 0 || loc.Prev != "" || loc.EntryDigest != "" ||
			loc.PolicySeq != 0 || loc.PolicyDigest != "" ||
			!noExtra(false, false, true, false) {
			return fmt.Errorf("%w: invalid issuance pending locator", ErrStorageIntegrityFailure)
		}
	case LocatorStatus:
		if loc.Kind != ev.Kind ||
			(loc.Kind != "credential_issuance" && loc.Kind != "credential_revocation" && loc.Kind != "status_change") ||
			!digestRE.MatchString(loc.EntryDigest) ||
			loc.Sequence != 0 || loc.Prev != "" ||
			loc.PolicySeq != ev.PolicySeq || loc.PolicyDigest != "" ||
			!noExtra(false, false, false, false) || len(loc.Journals) > 0 ||
			loc.ProtectionRevision != 0 || loc.ProtectionDigest != "" || loc.ApprovalBytes != "" {
			return fmt.Errorf("%w: invalid status pending locator", ErrStorageIntegrityFailure)
		}
	case LocatorProtection:
		if loc.Kind != "" || loc.Sequence != 0 || loc.Prev != "" || loc.EntryDigest != "" ||
			loc.PolicySeq != 0 || loc.PolicyDigest != "" || loc.Store != "" ||
			loc.FromSeq != 0 || loc.FromDigest != "" || loc.ToSeq != 0 || loc.ToDigest != "" ||
			loc.RequestID != "" || loc.Fingerprint != "" || len(loc.Journals) > 0 ||
			loc.ProtectionRevision < 2 || loc.ProtectionRevision >= 1<<53 ||
			!digestRE.MatchString(loc.ProtectionDigest) {
			return fmt.Errorf("%w: invalid protection pending locator", ErrStorageIntegrityFailure)
		}
		first := events[0]
		for _, e := range events {
			if e == nil || (e.Kind != "protection_state_change" && e.Kind != "protection_downgrade") ||
				e.ProtectionRevision != loc.ProtectionRevision || e.DetailDigest != loc.ProtectionDigest ||
				e.ReceiverNode != first.ReceiverNode || e.ActorKID != first.ActorKID ||
				e.Domain != first.Domain || e.EventTime != first.EventTime || e.Reason != first.Reason ||
				e.PolicySeq != 0 || e.SubjectNode != "" || e.SubjectAgent != "" || e.CredentialID != "" {
				return fmt.Errorf("%w: invalid protection pending event", ErrStorageIntegrityFailure)
			}
		}
	case LocatorActivation:
		if !kidRE.MatchString(loc.Fingerprint) ||
			(loc.Kind != "" && loc.Kind != ev.Kind) || loc.Sequence != 0 || loc.Prev != "" || loc.EntryDigest != "" ||
			loc.PolicyDigest != "" || loc.PolicySeq >= 1<<53 ||
			loc.Store != "" || loc.FromSeq != 0 || loc.FromDigest != "" || loc.ToSeq != 0 || loc.ToDigest != "" ||
			loc.RequestID != "" || len(loc.Journals) > 0 {
			return fmt.Errorf("%w: invalid activation pending locator", ErrStorageIntegrityFailure)
		}
		switch ev.Kind {
		case "caller_registration", "caller_removal", "key_rotation":
		default:
			return fmt.Errorf("%w: invalid activation pending event kind", ErrStorageIntegrityFailure)
		}
	default:
		return fmt.Errorf("%w: unknown pending locator type %q", ErrStorageIntegrityFailure, loc.Type)
	}
	if len(events) > 1 {
		if loc.Type == LocatorProtection {
			seen := map[string]bool{}
			for _, e := range events {
				if e == nil || e.EventID == "" || seen[e.EventID] {
					return fmt.Errorf("%w: invalid protection pending event set", ErrStorageIntegrityFailure)
				}
				seen[e.EventID] = true
			}
		} else if loc.Type == LocatorLifecycle && len(events) == 2 && ev.Kind == "lifecycle_transition" && events[1] != nil && events[1].Kind == "integrity_failure" {
			extra := events[1]
			if extra.EventID == ev.EventID || extra.ReceiverNode != ev.ReceiverNode ||
				extra.ActorKID != ev.ActorKID || extra.Domain != ev.Domain {
				return fmt.Errorf("%w: pending event set does not describe one containment transition", ErrStorageIntegrityFailure)
			}
		} else {
			if loc.Type != LocatorActivation || len(events) != 2 || events[1] == nil ||
				ev.Kind != "caller_registration" || events[1].Kind != "key_rotation" {
				return fmt.Errorf("%w: invalid multi-event pending locator", ErrStorageIntegrityFailure)
			}
			extra := events[1]
			if extra.EventID == ev.EventID || extra.ReceiverNode != ev.ReceiverNode ||
				extra.ActorKID != ev.ActorKID || extra.SubjectAgent != ev.SubjectAgent ||
				extra.Domain != ev.Domain {
				return fmt.Errorf("%w: pending event set does not describe one activation", ErrStorageIntegrityFailure)
			}
		}
	}
	return nil
}

// NewRecord signs a pending record for rawEvent and loc with priv.
func NewRecord(rawEvent []byte, loc Locator, priv ed25519.PrivateKey) (Record, []byte, error) {
	return NewRecordWithEvents([][]byte{rawEvent}, loc, priv)
}

// NewRecordWithEvents signs one pending record carrying every event of an
// atomic mutation. The first event is the primary event named by EventID.
func NewRecordWithEvents(rawEvents [][]byte, loc Locator, priv ed25519.PrivateKey) (Record, []byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Record{}, nil, fmt.Errorf("%w: pending record requires node key", ErrStorageIntegrityFailure)
	}
	if len(rawEvents) == 0 {
		return Record{}, nil, fmt.Errorf("%w: pending record requires at least one event", ErrStorageIntegrityFailure)
	}
	events := make([]*delegationadminaudit.Event, len(rawEvents))
	seen := map[string]bool{}
	for i, rawEvent := range rawEvents {
		ev, err := delegationadminaudit.ParseEvent(rawEvent)
		if err != nil {
			return Record{}, nil, fmt.Errorf("%w: pending event: %w", ErrStorageIntegrityFailure, err)
		}
		if seen[ev.EventID] {
			return Record{}, nil, fmt.Errorf("%w: duplicate pending event id %s", ErrStorageIntegrityFailure, ev.EventID)
		}
		seen[ev.EventID] = true
		events[i] = ev
	}
	if err := ValidateLocatorEvents(loc, events); err != nil {
		return Record{}, nil, err
	}
	rec := Record{
		V: Version, EventID: events[0].EventID,
		EventBytes: base64.StdEncoding.EncodeToString(rawEvents[0]),
		Locator:    loc, KeyID: identity.Fingerprint(priv.Public().(ed25519.PublicKey)),
	}
	for _, rawEvent := range rawEvents[1:] {
		rec.AdditionalEvents = append(rec.AdditionalEvents, base64.StdEncoding.EncodeToString(rawEvent))
	}
	unsigned := unsignedRecord{
		V: rec.V, EventID: rec.EventID, EventBytes: rec.EventBytes,
		AdditionalEvents: rec.AdditionalEvents,
		Locator:          rec.Locator, KeyID: rec.KeyID,
	}
	msg, err := jcs.Marshal(unsigned)
	if err != nil {
		return Record{}, nil, err
	}
	rec.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
	raw, err := jcs.Marshal(rec)
	if err != nil {
		return Record{}, nil, err
	}
	if len(raw) > maxPendingBytes {
		return Record{}, nil, fmt.Errorf("%w: pending record exceeds %d bytes", ErrStorageIntegrityFailure, maxPendingBytes)
	}
	return rec, raw, nil
}

// Write stores a pending record with the node's private-file protection.
func Write(dataDir, eventID string, raw []byte) error {
	if len(raw) > maxPendingBytes {
		return fmt.Errorf("%w: pending record exceeds %d bytes", ErrStorageIntegrityFailure, maxPendingBytes)
	}
	if _, err := secretfile.Write(Path(dataDir, eventID), raw, 0o600, secretfile.Key); err != nil {
		return fmt.Errorf("%w: write pending record: %w", ErrStorageIntegrityFailure, err)
	}
	return nil
}

// Remove deletes one pending record and syncs its directory.
func Remove(path string) error {
	if err := os.Remove(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("%w: remove pending record: %w", ErrStorageIntegrityFailure, err)
	}
	if _, err := fsutil.SyncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("%w: sync pending directory: %w", ErrStorageIntegrityFailure, err)
	}
	return nil
}

// Decode verifies one pending record's canonical encoding, node signature,
// event bytes and typed locator.
func Decode(raw []byte, name string, priv ed25519.PrivateKey) (Pending, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Pending{}, fmt.Errorf("%w: pending record requires node key", ErrStorageIntegrityFailure)
	}
	if len(raw) > maxPendingBytes {
		return Pending{}, fmt.Errorf("%w: pending record %q is too large", ErrStorageIntegrityFailure, name)
	}
	var rec Record
	if err := jcs.Unmarshal(raw, &rec); err != nil {
		return Pending{}, fmt.Errorf("%w: pending record %s: %v", ErrStorageIntegrityFailure, name, err)
	}
	canonical, err := jcs.Marshal(rec)
	if err != nil || !bytes.Equal(canonical, raw) {
		return Pending{}, fmt.Errorf("%w: pending record %s is not canonical", ErrStorageIntegrityFailure, name)
	}
	base := strings.TrimSuffix(name, ".json")
	if rec.V != Version || rec.EventID != base || ids.ValidateUUIDv7(rec.EventID) != nil ||
		rec.KeyID != identity.Fingerprint(priv.Public().(ed25519.PublicKey)) {
		return Pending{}, fmt.Errorf("%w: pending record %s header", ErrStorageIntegrityFailure, name)
	}
	sigRaw, err := base64.StdEncoding.Strict().DecodeString(rec.Sig)
	if err != nil || len(sigRaw) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sigRaw) != rec.Sig {
		return Pending{}, fmt.Errorf("%w: pending record %s signature encoding", ErrStorageIntegrityFailure, name)
	}
	unsigned := unsignedRecord{
		V: rec.V, EventID: rec.EventID, EventBytes: rec.EventBytes,
		AdditionalEvents: rec.AdditionalEvents,
		Locator:          rec.Locator, KeyID: rec.KeyID,
	}
	msg, err := jcs.Marshal(unsigned)
	if err != nil || !ed25519.Verify(priv.Public().(ed25519.PublicKey), msg, sigRaw) {
		return Pending{}, fmt.Errorf("%w: pending record %s signature", ErrStorageIntegrityFailure, name)
	}
	parseOne := func(encoded string) (delegationadminaudit.Event, []byte, error) {
		eventRaw, derr := base64.StdEncoding.Strict().DecodeString(encoded)
		if derr != nil || base64.StdEncoding.EncodeToString(eventRaw) != encoded {
			return delegationadminaudit.Event{}, nil, fmt.Errorf("%w: pending record %s event bytes", ErrStorageIntegrityFailure, name)
		}
		ev, perr := delegationadminaudit.ParseEvent(eventRaw)
		if perr != nil {
			return delegationadminaudit.Event{}, nil, fmt.Errorf("%w: pending record %s event", ErrStorageIntegrityFailure, name)
		}
		return *ev, eventRaw, nil
	}
	ev, eventRaw, err := parseOne(rec.EventBytes)
	if err != nil {
		return Pending{}, err
	}
	if ev.EventID != rec.EventID {
		return Pending{}, fmt.Errorf("%w: pending record %s event", ErrStorageIntegrityFailure, name)
	}
	events := make([]PendingEvent, 0, 1+len(rec.AdditionalEvents))
	eventPtrs := make([]*delegationadminaudit.Event, 0, 1+len(rec.AdditionalEvents))
	seen := map[string]bool{ev.EventID: true}
	addEvent := func(e delegationadminaudit.Event, raw []byte) error {
		digest, derr := e.Digest()
		if derr != nil {
			return fmt.Errorf("%w: pending record %s digest: %v", ErrStorageIntegrityFailure, name, derr)
		}
		ec := e
		events = append(events, PendingEvent{Event: &ec, Raw: raw, Digest: digest})
		eventPtrs = append(eventPtrs, &ec)
		return nil
	}
	if err := addEvent(ev, eventRaw); err != nil {
		return Pending{}, err
	}
	for _, encoded := range rec.AdditionalEvents {
		if encoded == "" {
			return Pending{}, fmt.Errorf("%w: pending record %s additional event bytes", ErrStorageIntegrityFailure, name)
		}
		e, raw, perr := parseOne(encoded)
		if perr != nil {
			return Pending{}, perr
		}
		if seen[e.EventID] {
			return Pending{}, fmt.Errorf("%w: pending record %s duplicate event id %s", ErrStorageIntegrityFailure, name, e.EventID)
		}
		seen[e.EventID] = true
		if err := addEvent(e, raw); err != nil {
			return Pending{}, err
		}
	}
	eventPtrs = eventPtrs[:0]
	for i := range events {
		eventPtrs = append(eventPtrs, events[i].Event)
	}
	if err := ValidateLocatorEvents(rec.Locator, eventPtrs); err != nil {
		return Pending{}, err
	}
	return Pending{Record: rec, Event: events[0].Event, Raw: events[0].Raw, Digest: events[0].Digest, Events: events}, nil
}

// ReadAll lists and verifies pending records strictly. Abandoned atomic-write
// temporary files are ignored, never removed: inspection is read-only. An
// operation that holds the protected operation lock (run/daemon.lock) may call
// CleanupAbandonedTemps explicitly.
func ReadAll(dataDir string, priv ed25519.PrivateKey) ([]Pending, error) {
	dir := AdminPendingDir(dataDir)
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: inspect pending directory: %w", ErrStorageIntegrityFailure, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: admin-pending is not a directory", ErrStorageIntegrityFailure)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: read pending directory: %w", ErrStorageIntegrityFailure, err)
	}
	out := make([]Pending, 0, len(entries))
	for _, ent := range entries {
		name := ent.Name()
		if !ent.IsDir() && strings.HasPrefix(name, ".tmp-") {
			tpath := filepath.Join(dir, name)
			fi, lerr := os.Lstat(tpath)
			if lerr != nil || !fi.Mode().IsRegular() {
				return nil, fmt.Errorf("%w: invalid pending temporary %q", ErrStorageIntegrityFailure, name)
			}
			continue
		}
		if ent.IsDir() || !strings.HasSuffix(name, ".json") {
			return nil, fmt.Errorf("%w: invalid pending entry %q", ErrStorageIntegrityFailure, name)
		}
		path := filepath.Join(dir, name)
		fi, lerr := os.Lstat(path)
		if lerr != nil || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: pending entry %q is not a regular file", ErrStorageIntegrityFailure, name)
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil, fmt.Errorf("%w: read pending record %q: %v", ErrStorageIntegrityFailure, name, rerr)
		}
		if len(raw) > maxPendingBytes {
			return nil, fmt.Errorf("%w: pending record %q is too large", ErrStorageIntegrityFailure, name)
		}
		p, derr := Decode(raw, name, priv)
		if derr != nil {
			return nil, derr
		}
		p.Path = path
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Record.Locator.Sequence != out[j].Record.Locator.Sequence {
			return out[i].Record.Locator.Sequence < out[j].Record.Locator.Sequence
		}
		return out[i].Record.EventID < out[j].Record.EventID
	})
	return out, nil
}

// CleanupAbandonedTemps removes abandoned atomic-write .tmp-* files from the
// admin-pending directory and syncs it when anything was removed. This is an
// explicit caller-owned step: the caller must hold the protected operation lock
// (run/daemon.lock) so no concurrent pending writer owns a temporary file.
// Read-only inspection and preflight paths must not call it.
func CleanupAbandonedTemps(dataDir string) error {
	dir := AdminPendingDir(dataDir)
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: inspect pending directory: %w", ErrStorageIntegrityFailure, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: admin-pending is not a directory", ErrStorageIntegrityFailure)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("%w: read pending directory: %w", ErrStorageIntegrityFailure, err)
	}
	removed := false
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasPrefix(name, ".tmp-") {
			continue
		}
		path := filepath.Join(dir, name)
		fi, lerr := os.Lstat(path)
		if lerr != nil || !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: invalid pending temporary %q", ErrStorageIntegrityFailure, name)
		}
		if rerr := os.Remove(path); rerr != nil {
			return fmt.Errorf("%w: remove abandoned pending temporary %q: %v", ErrStorageIntegrityFailure, name, rerr)
		}
		removed = true
	}
	if removed {
		if _, serr := fsutil.SyncDir(dir); serr != nil {
			return fmt.Errorf("%w: sync pending directory: %w", ErrStorageIntegrityFailure, serr)
		}
	}
	return nil
}

// Inspect is the uniform read-only pending-record inspection entry point. It
// is an alias for ReadAll: invalid records fail closed, abandoned atomic-write
// temporary files are reported/ignored without removal, and nothing is written,
// locked or repaired.
func Inspect(dataDir string, priv ed25519.PrivateKey) ([]Pending, error) {
	return ReadAll(dataDir, priv)
}

// InspectPending is an alias for Inspect.
func InspectPending(dataDir string, priv ed25519.PrivateKey) ([]Pending, error) {
	return ReadAll(dataDir, priv)
}
