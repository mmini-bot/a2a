package delegationprovisioning

import (
	"fmt"
	"os"
	"path/filepath"
)

// StagingDir returns staging/delegation for dataDir.
func StagingDir(dataDir string) string {
	return filepath.Join(dataDir, "staging", "delegation")
}

// CallerRequestsDir returns protected/caller-requests for dataDir.
func CallerRequestsDir(dataDir string) string {
	return filepath.Join(dataDir, "protected", "caller-requests")
}

// CheckStagingAvailable refuses a nonempty staging/delegation directory until
// the strict caller registration verifier exists (slice 4). It never reads or
// accepts the staged files. The earlier permissive staging verifier and move
// helper were removed rather than left available as if they verified caller
// requests; slice 4 adds the strict verifier and durable move.
func CheckStagingAvailable(dataDir string) error {
	dir := StagingDir(dataDir)
	fi, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: staging/delegation is not a directory", ErrStorageIntegrityFailure)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		return fmt.Errorf("%w: staging/delegation contains %d entr%s that cannot be verified until caller registration verification is available",
			ErrCallerRequestVerifierUnavailable, len(entries), map[bool]string{true: "y", false: "ies"}[len(entries) == 1])
	}
	return nil
}
