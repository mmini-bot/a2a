package delegationprovisioning

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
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
	pendingVersion           = 1
	pendingLocatorLifecycle  = "lifecycle_transition"
	pendingLocatorPolicyInit = "policy_installation"
	maxPendingBytes          = 64 << 10
)

// AdminPendingDir returns the pending administrative operation directory.
func AdminPendingDir(dataDir string) string {
	return filepath.Join(dataDir, "protected", "admin-pending")
}

// pendingLocator names the durable mutation a pending audit event belongs to.
// Lifecycle locators name the manifest entry by sequence, kind, previous
// digest and entry digest. Policy installation locators name the policy
// sequence and digest.
type pendingLocator struct {
	Type         string `json:"type"`
	Kind         string `json:"kind"`
	Sequence     int64  `json:"sequence"`
	Prev         string `json:"prev"`
	EntryDigest  string `json:"entry_digest"`
	PolicySeq    uint64 `json:"policy_seq"`
	PolicyDigest string `json:"policy_digest"`
}

type pendingRecord struct {
	V          int            `json:"v"`
	EventID    string         `json:"event_id"`
	EventBytes string         `json:"event_bytes"`
	Locator    pendingLocator `json:"locator"`
	KeyID      string         `json:"key_id"`
	Sig        string         `json:"sig"`
}

type unsignedPendingRecord struct {
	V          int            `json:"v"`
	EventID    string         `json:"event_id"`
	EventBytes string         `json:"event_bytes"`
	Locator    pendingLocator `json:"locator"`
	KeyID      string         `json:"key_id"`
}

type pendingOnDisk struct {
	path         string
	rec          pendingRecord
	event        *delegationadminaudit.Event
	raw          []byte
	digest       string
	entryIndex   int
	discard      bool
	eventPresent bool
}

func validLifecycleKind(kind Kind) bool {
	switch kind {
	case KindBegin, KindStoreCreated, KindEstablished, KindContainment, KindContainmentReleased, KindRetired:
		return true
	}
	return false
}

func pendingPath(dataDir, eventID string) string {
	return filepath.Join(AdminPendingDir(dataDir), eventID+".json")
}

func newPendingRecord(rawEvent []byte, loc pendingLocator, priv ed25519.PrivateKey) (pendingRecord, []byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return pendingRecord{}, nil, fmt.Errorf("%w: pending record requires node key", ErrInvalid)
	}
	ev, err := delegationadminaudit.ParseEvent(rawEvent)
	if err != nil {
		return pendingRecord{}, nil, fmt.Errorf("%w: pending event: %w", ErrStorageIntegrityFailure, err)
	}
	rec := pendingRecord{
		V: pendingVersion, EventID: ev.EventID,
		EventBytes: base64.StdEncoding.EncodeToString(rawEvent),
		Locator:    loc, KeyID: identity.Fingerprint(priv.Public().(ed25519.PublicKey)),
	}
	unsigned := unsignedPendingRecord{
		V: rec.V, EventID: rec.EventID, EventBytes: rec.EventBytes,
		Locator: rec.Locator, KeyID: rec.KeyID,
	}
	msg, err := jcs.Marshal(unsigned)
	if err != nil {
		return pendingRecord{}, nil, err
	}
	rec.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
	raw, err := jcs.Marshal(rec)
	if err != nil {
		return pendingRecord{}, nil, err
	}
	return rec, raw, nil
}

func writePendingRecord(dataDir string, eventID string, raw []byte) error {
	if _, err := secretfile.Write(pendingPath(dataDir, eventID), raw, 0o600, secretfile.Key); err != nil {
		return fmt.Errorf("%w: write pending record: %w", ErrStorageIntegrityFailure, err)
	}
	return nil
}

func removePendingRecord(path string) error {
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

func validatePendingLocator(loc pendingLocator, ev *delegationadminaudit.Event) error {
	switch loc.Type {
	case pendingLocatorLifecycle:
		if ev.Kind != "lifecycle_transition" || !validLifecycleKind(Kind(loc.Kind)) ||
			loc.Sequence < 1 || !digestRE.MatchString(loc.Prev) || !digestRE.MatchString(loc.EntryDigest) ||
			loc.PolicySeq != 0 || loc.PolicyDigest != "" || ev.DetailDigest != loc.EntryDigest {
			return fmt.Errorf("%w: invalid lifecycle pending locator", ErrStorageIntegrityFailure)
		}
	case pendingLocatorPolicyInit:
		if loc.Kind != "policy_installation" || loc.Sequence != 0 || loc.Prev != "" ||
			loc.EntryDigest != "" || loc.PolicySeq == 0 || !digestRE.MatchString(loc.PolicyDigest) ||
			ev.Kind != "policy_installation" || ev.PolicySeq != loc.PolicySeq || ev.DetailDigest != loc.PolicyDigest {
			return fmt.Errorf("%w: invalid policy pending locator", ErrStorageIntegrityFailure)
		}
	default:
		return fmt.Errorf("%w: unknown pending locator type %q", ErrStorageIntegrityFailure, loc.Type)
	}
	return nil
}

func decodePendingRecord(raw []byte, name string, priv ed25519.PrivateKey) (pendingOnDisk, error) {
	var rec pendingRecord
	if err := jcs.Unmarshal(raw, &rec); err != nil {
		return pendingOnDisk{}, fmt.Errorf("%w: pending record %s: %v", ErrStorageIntegrityFailure, name, err)
	}
	canonical, err := jcs.Marshal(rec)
	if err != nil || !bytes.Equal(canonical, raw) {
		return pendingOnDisk{}, fmt.Errorf("%w: pending record %s is not canonical", ErrStorageIntegrityFailure, name)
	}
	base := strings.TrimSuffix(name, ".json")
	if rec.V != pendingVersion || rec.EventID != base || ids.ValidateUUIDv7(rec.EventID) != nil ||
		rec.KeyID != identity.Fingerprint(priv.Public().(ed25519.PublicKey)) {
		return pendingOnDisk{}, fmt.Errorf("%w: pending record %s header", ErrStorageIntegrityFailure, name)
	}
	sigRaw, err := base64.StdEncoding.Strict().DecodeString(rec.Sig)
	if err != nil || len(sigRaw) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sigRaw) != rec.Sig {
		return pendingOnDisk{}, fmt.Errorf("%w: pending record %s signature encoding", ErrStorageIntegrityFailure, name)
	}
	unsigned := unsignedPendingRecord{
		V: rec.V, EventID: rec.EventID, EventBytes: rec.EventBytes,
		Locator: rec.Locator, KeyID: rec.KeyID,
	}
	msg, err := jcs.Marshal(unsigned)
	if err != nil || !ed25519.Verify(priv.Public().(ed25519.PublicKey), msg, sigRaw) {
		return pendingOnDisk{}, fmt.Errorf("%w: pending record %s signature", ErrStorageIntegrityFailure, name)
	}
	eventRaw, err := base64.StdEncoding.Strict().DecodeString(rec.EventBytes)
	if err != nil || base64.StdEncoding.EncodeToString(eventRaw) != rec.EventBytes {
		return pendingOnDisk{}, fmt.Errorf("%w: pending record %s event bytes", ErrStorageIntegrityFailure, name)
	}
	ev, err := delegationadminaudit.ParseEvent(eventRaw)
	if err != nil || ev.EventID != rec.EventID {
		return pendingOnDisk{}, fmt.Errorf("%w: pending record %s event", ErrStorageIntegrityFailure, name)
	}
	if err := validatePendingLocator(rec.Locator, ev); err != nil {
		return pendingOnDisk{}, err
	}
	digest, err := ev.Digest()
	if err != nil {
		return pendingOnDisk{}, fmt.Errorf("%w: pending record %s digest: %v", ErrStorageIntegrityFailure, name, err)
	}
	return pendingOnDisk{rec: rec, event: ev, raw: eventRaw, digest: digest}, nil
}

func readPendingRecords(dataDir string, priv ed25519.PrivateKey) ([]pendingOnDisk, error) {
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
	out := make([]pendingOnDisk, 0, len(entries))
	removedTemp := false
	for _, ent := range entries {
		name := ent.Name()
		if !ent.IsDir() && strings.HasPrefix(name, ".tmp-") {
			// A crash inside the atomic pending write can leave its temporary
			// file behind before the rename. Only authorized init recovery reads
			// this directory (under the daemon lock), so it removes the
			// abandoned temporary file; published records stay strictly checked.
			tpath := filepath.Join(dir, name)
			fi, lerr := os.Lstat(tpath)
			if lerr != nil || !fi.Mode().IsRegular() {
				return nil, fmt.Errorf("%w: invalid pending temporary %q", ErrStorageIntegrityFailure, name)
			}
			if rerr := os.Remove(tpath); rerr != nil {
				return nil, fmt.Errorf("%w: remove abandoned pending temporary %q: %v", ErrStorageIntegrityFailure, name, rerr)
			}
			removedTemp = true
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
		p, derr := decodePendingRecord(raw, name, priv)
		if derr != nil {
			return nil, derr
		}
		p.path = path
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].rec.Locator.Sequence != out[j].rec.Locator.Sequence {
			return out[i].rec.Locator.Sequence < out[j].rec.Locator.Sequence
		}
		return out[i].rec.EventID < out[j].rec.EventID
	})
	if removedTemp {
		if _, serr := fsutil.SyncDir(dir); serr != nil {
			return nil, fmt.Errorf("%w: sync pending directory: %w", ErrStorageIntegrityFailure, serr)
		}
	}
	return out, nil
}
