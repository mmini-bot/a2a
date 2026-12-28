package delegationprovisioning

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/roster"
)

// StagingDir returns staging/delegation for dataDir.
func StagingDir(dataDir string) string {
	return delegationcaller.StagingDir(dataDir)
}

// CallerRequestsDir returns protected/caller-requests for dataDir.
func CallerRequestsDir(dataDir string) string {
	return delegationcaller.CallerRequestsDir(dataDir)
}

// CheckStagingAvailable validates the staging directory shape. Staged caller
// requests require node, roster and policy context and are verified by Init.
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
	return nil
}

// ReconcileStagedRequests verifies every staged caller request against the
// node, authenticated roster, policy and clock, requires each staged file to be
// listed in the signed begin entry, and moves listed files into
// protected/caller-requests. A staged file not listed in begin refuses.
func ReconcileStagedRequests(m *Manifest, dataDir, nodeID string, nodeKey ed25519.PrivateKey, r *roster.Roster, policy *delegationpolicy.Policy) error {
	if m == nil {
		return fmt.Errorf("%w: missing manifest", ErrStorageIntegrityFailure)
	}
	begin := m.Begin()
	verifyOpts := delegationcaller.VerifyRequestOptions{
		NodeID: nodeID, NodeKey: nodeKey, Roster: r, Policy: policy, Now: stagingNow(),
	}
	listed := map[string]bool{}
	for _, d := range begin.StagedRequestDigests {
		if listed[d] {
			return fmt.Errorf("%w: duplicate staged request digest %s in begin", ErrStorageIntegrityFailure, d)
		}
		listed[d] = true
	}
	rawStaged, err := delegationcaller.ListStagedFiles(dataDir)
	if err != nil {
		return err
	}
	for _, item := range rawStaged {
		if !listed[item.Digest] {
			return fmt.Errorf("%w: staged caller request %q (%s) is not listed in the begin entry",
				ErrStagedRequestNotListed, item.Name, item.Digest)
		}
	}
	staged := make([]delegationcaller.StagedRequest, 0, len(rawStaged))
	for _, item := range rawStaged {
		// Committed staged requests are authenticated against their begin
		// digests without reapplying first-attempt challenge freshness.
		req, verr := delegationcaller.VerifyRequestForNode(item.Raw, verifyOpts)
		if verr != nil {
			return fmt.Errorf("%s: %w", item.Name, verr)
		}
		item.Request = req
		staged = append(staged, item)
	}
	if len(staged) > 0 {
		destDir := CallerRequestsDir(dataDir)
		if err := os.MkdirAll(destDir, 0o700); err != nil {
			return err
		}
		if _, err := fsutil.SyncDir(filepath.Dir(destDir)); err != nil {
			return err
		}
		for _, item := range staged {
			if !listed[item.Digest] {
				return fmt.Errorf("%w: staged caller request %q (%s) is not listed in the begin entry",
					ErrStagedRequestNotListed, item.Name, item.Digest)
			}
			dest := filepath.Join(destDir, item.Request.ChallengeID+".json")
			if _, lerr := os.Lstat(dest); lerr == nil {
				raw, rerr := os.ReadFile(dest)
				if rerr != nil {
					return rerr
				}
				if delegationcaller.RequestDigest(raw) != item.Digest {
					return fmt.Errorf("%w: destination %s already holds a different caller request", ErrStorageIntegrityFailure, dest)
				}
			} else if !os.IsNotExist(lerr) {
				return lerr
			}
			if err := os.Rename(item.Path, dest); err != nil {
				return err
			}
			if _, err := fsutil.SyncDir(StagingDir(dataDir)); err != nil {
				return err
			}
			if _, err := fsutil.SyncDir(destDir); err != nil {
				return err
			}
		}
	}
	// Every digest listed in begin must now be present either still staged or
	// in protected/caller-requests.
	remaining, err := delegationcaller.ListStagedFiles(dataDir)
	if err != nil {
		return err
	}
	found := map[string]bool{}
	for _, item := range remaining {
		if !listed[item.Digest] {
			return fmt.Errorf("%w: staged caller request %q (%s) is not listed in the begin entry",
				ErrStagedRequestNotListed, item.Name, item.Digest)
		}
		if _, verr := delegationcaller.VerifyRequestForNode(item.Raw, verifyOpts); verr != nil {
			return fmt.Errorf("%s: %w", item.Name, verr)
		}
		found[item.Digest] = true
	}
	publishedDir := CallerRequestsDir(dataDir)
	entries, derr := os.ReadDir(publishedDir)
	if derr != nil && !os.IsNotExist(derr) {
		return derr
	}
	for _, ent := range entries {
		if ent.IsDir() || filepath.Ext(ent.Name()) != ".json" {
			continue
		}
		path := filepath.Join(publishedDir, ent.Name())
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		digest := delegationcaller.RequestDigest(raw)
		if !listed[digest] {
			continue
		}
		po := verifyOpts
		po.Unexpired = false
		if _, verr := delegationcaller.VerifyRequestForNode(raw, po); verr != nil {
			return fmt.Errorf("%s: %w", ent.Name(), verr)
		}
		found[digest] = true
	}
	missing := make([]string, 0)
	for d := range listed {
		if !found[d] {
			missing = append(missing, d)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("%w: begin lists staged caller request %s that is neither staged nor published", ErrStorageIntegrityFailure, missing[0])
	}
	return nil
}
