package delegationprovisioning

import (
	"fmt"
	"os"
	"path/filepath"
)

// HasProtectedArtifact reports whether any protected delegation artifact
// exists: protected/, state/protection or state/delegation-*. Staging is not a
// protected artifact.
func isPolicyWorkstationFile(name string) bool {
	switch name {
	case "caller-approval-ledger.jsonl", "caller-approval-ledger.lock", "caller-approval.json":
		return true
	}
	return false
}

func HasProtectedArtifact(dataDir string) bool {
	if _, err := os.Lstat(filepath.Join(dataDir, "protected")); err == nil {
		entries, rerr := os.ReadDir(filepath.Join(dataDir, "protected"))
		if rerr != nil {
			return true
		}
		for _, e := range entries {
			if !isPolicyWorkstationFile(e.Name()) {
				return true
			}
		}
	}
	if _, err := os.Lstat(filepath.Join(dataDir, "state", "protection")); err == nil {
		return true
	}
	entries, err := os.ReadDir(filepath.Join(dataDir, "state"))
	if err == nil {
		for _, e := range entries {
			if hasDelegationStatePrefix(e.Name()) {
				return true
			}
		}
	}
	return false
}

func hasDelegationStatePrefix(name string) bool {
	const prefix = "delegation-"
	return len(name) > len(prefix) && name[:len(prefix)] == prefix
}

// hasOtherProtectedArtifact is the lone-.next check: it ignores the manifest
// and .next paths themselves (and the protected directory that holds them) but
// counts every other protected artifact.
func hasOtherProtectedArtifact(dataDir string) bool {
	if _, err := os.Lstat(filepath.Join(dataDir, "state", "protection")); err == nil {
		return true
	}
	entries, err := os.ReadDir(filepath.Join(dataDir, "state"))
	if err == nil {
		for _, e := range entries {
			if hasDelegationStatePrefix(e.Name()) {
				return true
			}
		}
	}
	prot, err := os.ReadDir(filepath.Join(dataDir, "protected"))
	if err != nil {
		if os.IsNotExist(err) {
			return false
		}
		return true
	}
	for _, e := range prot {
		if e.Name() == "provisioning.json" || e.Name() == "provisioning.json.next" || isPolicyWorkstationFile(e.Name()) {
			continue
		}
		return true
	}
	return false
}

// Mode returns the lifecycle mode named by the manifest's latest entry.
func (m *Manifest) Mode() Mode {
	if m == nil || len(m.entries) == 0 {
		return ModeUnprovisioned
	}
	switch m.entries[len(m.entries)-1].Kind {
	case KindBegin, KindStoreCreated:
		return ModeProvisioning
	case KindEstablished:
		return ModeNormal
	case KindContainment:
		return ModeContained
	case KindContainmentReleased:
		return ModeReleased
	case KindRetired:
		return ModeRetired
	}
	return ""
}

// DeriveMode derives the lifecycle mode from the manifest, protected
// artifacts and switches. A protected artifact or delegation switch without a
// manifest is storage_integrity_failure.
func DeriveMode(m *Manifest, dataDir string, switches Switches) (Mode, error) {
	if m == nil {
		if switches.Any() || HasProtectedArtifact(dataDir) {
			return "", fmt.Errorf("%w: protected artifact or delegation switch without manifest", ErrStorageIntegrityFailure)
		}
		return ModeUnprovisioned, nil
	}
	if len(m.entries) == 0 {
		return "", fmt.Errorf("%w: empty manifest", ErrStorageIntegrityFailure)
	}
	mode := m.Mode()
	if mode == "" {
		return "", fmt.Errorf("%w: unknown manifest state", ErrStorageIntegrityFailure)
	}
	return mode, nil
}
