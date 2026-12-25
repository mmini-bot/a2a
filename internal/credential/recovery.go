package credential

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mmini-bot/a2a/internal/recoverystate"
)

// Recovery-state errors. Every one wraps ErrInvalid.
var (
	ErrMissing         = fmt.Errorf("%w: missing credential recovery state", ErrInvalid)
	ErrCheckpoint      = fmt.Errorf("%w: corrupt credential recovery checkpoint", ErrInvalid)
	ErrStorageRollback = fmt.Errorf("%w: credential storage rollback", ErrInvalid)
	ErrStorageIdentity = fmt.Errorf("%w: credential storage identity mismatch", ErrInvalid)
	ErrCorrupt         = fmt.Errorf("%w: credential storage does not match recovery state", ErrInvalid)
)

const recoveryKind = "credential"

func mapRecoveryError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, os.ErrExist), errors.Is(err, os.ErrNotExist), errors.Is(err, os.ErrPermission):
		return err
	case errors.Is(err, recoverystate.ErrMissing):
		return fmt.Errorf("%w: %v", ErrMissing, err)
	case errors.Is(err, recoverystate.ErrCheckpoint):
		return fmt.Errorf("%w: %v", ErrCheckpoint, err)
	case errors.Is(err, recoverystate.ErrStorageRollback):
		return fmt.Errorf("%w: %v", ErrStorageRollback, err)
	case errors.Is(err, recoverystate.ErrStorageIdentity):
		return fmt.Errorf("%w: %v", ErrStorageIdentity, err)
	case errors.Is(err, recoverystate.ErrCorrupt):
		return fmt.Errorf("%w: %v", ErrCorrupt, err)
	case errors.Is(err, recoverystate.ErrInvalid):
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	default:
		return err
	}
}

// InitRecovery explicitly initializes recovery state for a credential store,
// either new or migrated from an existing legacy directory. It validates every
// existing document and revocation marker, records the one store identity, and
// signs a checkpoint binding the complete inventory. It refuses to overwrite an
// existing identity marker or checkpoint, because re-initializing after loss
// would hide the loss.
func InitRecovery(dir, checkpointPath string, priv ed25519.PrivateKey) (*Store, error) {
	head, err := scanCredentialState(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			head = recoverystate.Head{Count: 0, Digest: recoverystate.EmptyDigest()}
		} else {
			return nil, err
		}
	}
	head.Revision = 0
	state, err := recoverystate.Init(recoverystate.Config{
		Kind: recoveryKind, Dir: dir, CheckpointPath: checkpointPath, PrivateKey: priv,
	}, head)
	if err != nil {
		return nil, mapRecoveryError(err)
	}
	return &Store{dir: dir, recovery: state}, nil
}

// OpenRecovery opens a credential store whose recovery state was explicitly
// initialized. Missing, corrupt, changed-identity, or rolled-back state is
// refused; the store is never created or re-initialized here.
func OpenRecovery(dir, checkpointPath string, priv ed25519.PrivateKey) (*Store, error) {
	state, err := recoverystate.Open(recoverystate.Config{
		Kind: recoveryKind, Dir: dir, CheckpointPath: checkpointPath, PrivateKey: priv,
	})
	if err != nil {
		return nil, mapRecoveryError(err)
	}
	s := &Store{dir: dir, recovery: state}
	head, err := scanCredentialState(dir)
	if err != nil {
		return nil, err
	}
	if err := s.checkRecoveryHead(head); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) checkRecoveryHead(head recoverystate.Head) error {
	cp := s.recovery.Head()
	if head.Count < cp.Count {
		return ErrStorageRollback
	}
	if head.Count != cp.Count || head.Digest != cp.Digest {
		return ErrCorrupt
	}
	return nil
}

func (s *Store) verifyRecoveryLocked() error {
	if s.recovery == nil {
		return nil
	}
	if err := s.recovery.VerifyHandle(); err != nil {
		return mapRecoveryError(err)
	}
	head, err := scanCredentialState(s.dir)
	if err != nil {
		return err
	}
	return s.checkRecoveryHead(head)
}

func (s *Store) advanceRecoveryLocked() error {
	if s.recovery == nil {
		return nil
	}
	head, err := scanCredentialState(s.dir)
	if err != nil {
		return err
	}
	head.Revision = s.recovery.Head().Revision + 1
	if err := s.recovery.Advance(head); err != nil {
		return mapRecoveryError(err)
	}
	return nil
}

// scanCredentialState computes the ordered digest of every credential document
// and revocation marker. It also rejects undocumented files, malformed
// documents, id/file name mismatches, and non-regular files: the checkpoint
// must describe exactly what the store holds.
func scanCredentialState(dir string) (recoverystate.Head, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return recoverystate.Head{}, err
	}
	var records []string
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue // Internal identity/atomic-write files.
		}
		if !e.Type().IsRegular() {
			return recoverystate.Head{}, fmt.Errorf("%w: %s is not a regular file", ErrCorrupt, name)
		}
		switch {
		case strings.HasSuffix(name, ".json"):
			raw, err := readRegular(filepath.Join(dir, name))
			if err != nil {
				return recoverystate.Head{}, fmt.Errorf("%w: %v", ErrCorrupt, err)
			}
			c, err := parseSummary(raw)
			if err != nil {
				return recoverystate.Head{}, fmt.Errorf("%w: %s: %v", ErrCorrupt, name, err)
			}
			if name != c.ID+".json" {
				return recoverystate.Head{}, fmt.Errorf("%w: credential id does not match %s", ErrCorrupt, name)
			}
			records = append(records, name+"\x00"+contentHash(raw))
		case strings.HasSuffix(name, ".json.revoked"):
			raw, err := readRegular(filepath.Join(dir, name))
			if err != nil {
				return recoverystate.Head{}, fmt.Errorf("%w: %v", ErrCorrupt, err)
			}
			records = append(records, name+"\x00"+contentHash(raw))
		default:
			return recoverystate.Head{}, fmt.Errorf("%w: unexpected file %s", ErrCorrupt, name)
		}
	}
	sort.Strings(records)
	h := sha256.New()
	for _, r := range records {
		_, _ = io.WriteString(h, r)
		_, _ = io.WriteString(h, "\n")
	}
	return recoverystate.Head{
		Count:  uint64(len(records)),
		Digest: "sha256:" + hex.EncodeToString(h.Sum(nil)),
	}, nil
}

func readRegular(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	return os.ReadFile(path)
}

func contentHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
