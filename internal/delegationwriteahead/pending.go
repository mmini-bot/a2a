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
	Version           = 1
	maxPendingBytes   = 64 << 10
	LocatorLifecycle  = "lifecycle_transition"
	LocatorPolicy     = "policy_installation"
	LocatorRecovery   = "storage_recovery"
	LocatorIssuance   = "issuance"
	LocatorActivation = "activation"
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
	Type         string                  `json:"type"`
	Kind         string                  `json:"kind"`
	Sequence     int64                   `json:"sequence"`
	Prev         string                  `json:"prev"`
	EntryDigest  string                  `json:"entry_digest"`
	PolicySeq    uint64                  `json:"policy_seq"`
	PolicyDigest string                  `json:"policy_digest"`
	Store        string                  `json:"store,omitempty"`
	FromSeq      uint64                  `json:"from_seq,omitempty"`
	FromDigest   string                  `json:"from_digest,omitempty"`
	ToSeq        uint64                  `json:"to_seq,omitempty"`
	ToDigest     string                  `json:"to_digest,omitempty"`
	RequestID    string                  `json:"request_id,omitempty"`
	Fingerprint  string                  `json:"fingerprint,omitempty"`
	Journals     []RecoveryJournalTarget `json:"journals,omitempty"`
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

// Record is the on-disk node-signed pending record.
type Record struct {
	V          int     `json:"v"`
	EventID    string  `json:"event_id"`
	EventBytes string  `json:"event_bytes"`
	Locator    Locator `json:"locator"`
	KeyID      string  `json:"key_id"`
	Sig        string  `json:"sig"`
}

type unsignedRecord struct {
	V          int     `json:"v"`
	EventID    string  `json:"event_id"`
	EventBytes string  `json:"event_bytes"`
	Locator    Locator `json:"locator"`
	KeyID      string  `json:"key_id"`
}

// Pending is a decoded, verified pending record.
type Pending struct {
	Path   string
	Record Record
	Event  *delegationadminaudit.Event
	Raw    []byte
	Digest string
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
	if ev == nil {
		return fmt.Errorf("%w: pending locator requires event", ErrStorageIntegrityFailure)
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
			if loc.Store != "admission" || len(loc.Journals) != 3 {
				return fmt.Errorf("%w: invalid storage_recovery journal targets", ErrStorageIntegrityFailure)
			}
			seen := map[string]bool{}
			for _, j := range loc.Journals {
				switch j.Journal {
				case "admission", "rejection", "outcome":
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
	case LocatorActivation:
		if !kidRE.MatchString(loc.Fingerprint) ||
			(loc.Kind != "" && loc.Kind != ev.Kind) || loc.Sequence != 0 || loc.Prev != "" || loc.EntryDigest != "" ||
			loc.PolicySeq != 0 || loc.PolicyDigest != "" ||
			!noExtra(false, false, false, true) {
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
	return nil
}

// NewRecord signs a pending record for rawEvent and loc with priv.
func NewRecord(rawEvent []byte, loc Locator, priv ed25519.PrivateKey) (Record, []byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Record{}, nil, fmt.Errorf("%w: pending record requires node key", ErrStorageIntegrityFailure)
	}
	ev, err := delegationadminaudit.ParseEvent(rawEvent)
	if err != nil {
		return Record{}, nil, fmt.Errorf("%w: pending event: %w", ErrStorageIntegrityFailure, err)
	}
	if err := ValidateLocator(loc, ev); err != nil {
		return Record{}, nil, err
	}
	rec := Record{
		V: Version, EventID: ev.EventID,
		EventBytes: base64.StdEncoding.EncodeToString(rawEvent),
		Locator:    loc, KeyID: identity.Fingerprint(priv.Public().(ed25519.PublicKey)),
	}
	unsigned := unsignedRecord{
		V: rec.V, EventID: rec.EventID, EventBytes: rec.EventBytes,
		Locator: rec.Locator, KeyID: rec.KeyID,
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
	return rec, raw, nil
}

// Write stores a pending record with the node's private-file protection.
func Write(dataDir, eventID string, raw []byte) error {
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
		Locator: rec.Locator, KeyID: rec.KeyID,
	}
	msg, err := jcs.Marshal(unsigned)
	if err != nil || !ed25519.Verify(priv.Public().(ed25519.PublicKey), msg, sigRaw) {
		return Pending{}, fmt.Errorf("%w: pending record %s signature", ErrStorageIntegrityFailure, name)
	}
	eventRaw, err := base64.StdEncoding.Strict().DecodeString(rec.EventBytes)
	if err != nil || base64.StdEncoding.EncodeToString(eventRaw) != rec.EventBytes {
		return Pending{}, fmt.Errorf("%w: pending record %s event bytes", ErrStorageIntegrityFailure, name)
	}
	ev, err := delegationadminaudit.ParseEvent(eventRaw)
	if err != nil || ev.EventID != rec.EventID {
		return Pending{}, fmt.Errorf("%w: pending record %s event", ErrStorageIntegrityFailure, name)
	}
	if err := ValidateLocator(rec.Locator, ev); err != nil {
		return Pending{}, err
	}
	digest, err := ev.Digest()
	if err != nil {
		return Pending{}, fmt.Errorf("%w: pending record %s digest: %v", ErrStorageIntegrityFailure, name, err)
	}
	return Pending{Record: rec, Event: ev, Raw: eventRaw, Digest: digest}, nil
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
