package delegationprovisioning

import (
	"crypto/ed25519"
	"fmt"
	"os"

	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
)

// ManifestInspection is the read-only view of the provisioning manifest and
// any pending provisioning.json.next. It never renames, creates, removes or
// locks anything. NextAction is one of:
//   - "promote_existing": current plus one valid entry that Open would rename
//     over current at the next start;
//   - "promote_lone": a lone first begin entry with no other protected
//     artifact that Open would rename at the next start;
//   - "remove": a stray .next beside a valid current that Open would remove
//     with a warning;
//   - "": no .next file.
type ManifestInspection struct {
	Present       bool
	Entries       []Entry
	EntryDigests  []string
	Roles         []Role
	Mode          Mode
	EffectiveMode Mode
	NextPresent   bool
	NextAction    string
	NextEntries   []Entry
	Warnings      []string
}

// InspectManifest loads and verifies the manifest read-only, applying the
// section 4.2 rules as observations rather than mutations. It fails closed
// with ErrStorageIntegrityFailure for unverifiable current manifests, invalid
// lone .next files and protected artifacts or switches without a manifest.
func InspectManifest(dataDir, nodeID string, priv ed25519.PrivateKey, switches Switches) (*ManifestInspection, error) {
	if dataDir == "" || !identity.ValidNodeID(nodeID) || len(priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalid
	}
	curPath, nextPath := ManifestPath(dataDir), ManifestNextPath(dataDir)
	out := &ManifestInspection{}
	_, curErr := os.Lstat(curPath)
	curExists := curErr == nil
	if curErr != nil && !os.IsNotExist(curErr) {
		return nil, fmt.Errorf("%w: current manifest: %v", ErrStorageIntegrityFailure, curErr)
	}
	_, nextErr := os.Lstat(nextPath)
	nextExists := nextErr == nil
	if nextErr != nil && !os.IsNotExist(nextErr) {
		return nil, fmt.Errorf("%w: provisioning.json.next: %v", ErrStorageIntegrityFailure, nextErr)
	}
	if !curExists {
		if nextExists {
			if fi, lerr := os.Lstat(nextPath); lerr != nil || !fi.Mode().IsRegular() {
				return nil, fmt.Errorf("%w: provisioning.json.next is not a regular file", ErrStorageIntegrityFailure)
			}
			nextRaw, err := readManifestFile(nextPath)
			if err != nil {
				return nil, fmt.Errorf("%w: provisioning.json.next: %v", ErrStorageIntegrityFailure, err)
			}
			next, err := parseManifest(nextRaw, nodeID, priv)
			if err != nil || len(next) != 1 || next[0].Kind != KindBegin || hasOtherProtectedArtifact(dataDir) {
				return nil, fmt.Errorf("%w: unusable lone provisioning.json.next", ErrStorageIntegrityFailure)
			}
			mode, derr := DeriveMode(&Manifest{entries: next}, dataDir, switches)
			if derr != nil {
				return nil, derr
			}
			out.Present = false
			out.Mode = mode
			out.EffectiveMode = mode
			out.NextPresent = true
			out.NextAction = "promote_lone"
			out.NextEntries = cloneEntries(next)
			out.Roles = rolesFromEntries(next)
			digests, derr := entryDigests(next)
			if derr != nil {
				return nil, derr
			}
			out.EntryDigests = digests
			return out, nil
		}
		mode, err := DeriveMode(nil, dataDir, switches)
		if err != nil {
			return nil, err
		}
		out.Mode = mode
		out.EffectiveMode = mode
		return out, nil
	}
	raw, err := readManifestFile(curPath)
	if err != nil {
		return nil, fmt.Errorf("%w: current manifest: %v", ErrStorageIntegrityFailure, err)
	}
	entries, err := parseManifest(raw, nodeID, priv)
	if err != nil {
		return nil, fmt.Errorf("%w: current manifest unverifiable: %v", ErrStorageIntegrityFailure, err)
	}
	out.Present = true
	out.Entries = cloneEntries(entries)
	out.Roles = rolesFromEntries(entries)
	digests, derr := entryDigests(entries)
	if derr != nil {
		return nil, derr
	}
	out.EntryDigests = digests
	mode, err := DeriveMode(&Manifest{entries: entries}, dataDir, switches)
	if err != nil {
		return nil, err
	}
	out.Mode = mode
	out.EffectiveMode = mode
	if nextExists {
		out.NextPresent = true
		fi, lerr := os.Lstat(nextPath)
		if lerr != nil || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: provisioning.json.next is not a regular file", ErrStorageIntegrityFailure)
		}
		nextRaw, rerr := readManifestFile(nextPath)
		if rerr == nil {
			if next, perr := parseManifest(nextRaw, nodeID, priv); perr == nil &&
				len(next) == len(entries)+1 && prefixEntriesEqual(next[:len(entries)], entries) {
				out.NextAction = "promote_existing"
				out.NextEntries = cloneEntries(next)
				if em, ederr := DeriveMode(&Manifest{entries: next}, dataDir, switches); ederr == nil {
					out.EffectiveMode = em
				}
			}
		}
		if out.NextAction == "" {
			out.NextAction = "remove"
			out.Warnings = append(out.Warnings, "removed stray provisioning.json.next")
		}
	}
	return out, nil
}

func rolesFromEntries(entries []Entry) []Role {
	if len(entries) == 0 {
		return nil
	}
	var out []Role
	for _, s := range entries[0].Roles {
		out = append(out, Role(s))
	}
	return out
}

func entryDigests(entries []Entry) ([]string, error) {
	out := make([]string, len(entries))
	for i := range entries {
		d, err := entries[i].Digest()
		if err != nil {
			return nil, fmt.Errorf("%w: manifest entry %d: %v", ErrStorageIntegrityFailure, i+1, err)
		}
		out[i] = d
	}
	return out, nil
}

// StorePaths returns the state directory and signed checkpoint path for one
// provisioning store. It is exported so read-only inspection outside this
// package addresses the same files without duplicating the layout.
func StorePaths(dataDir string, s StoreName) (dir, checkpoint string) {
	return storePaths(dataDir, s)
}

// StoreArtifactExists reports whether any on-disk artifact of store s exists.
func StoreArtifactExists(dataDir string, s StoreName) bool {
	return storeArtifactExists(dataDir, s)
}

// KnownStoreNames returns the provisioning store inventory in canonical order.
func KnownStoreNames() []StoreName {
	return append([]StoreName(nil), storeOrder...)
}

// InspectInventoryArtifacts runs the read-only unrecorded-artifact scan of
// section 4.3/4.5 without opening or modifying any store.
func InspectInventoryArtifacts(m *Manifest, dataDir string) error {
	return scanUnrecordedArtifacts(m, dataDir)
}

// InspectPendingRecords lists and verifies protected/admin-pending records
// read-only through the write-ahead inspection entry point.
func InspectPendingRecords(dataDir string, priv ed25519.PrivateKey) ([]delegationwriteahead.Pending, error) {
	return delegationwriteahead.Inspect(dataDir, priv)
}
