package roster

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/recoverystate"
)

// Recovery-state errors for the legacy roster store.
var (
	ErrRecoveryInvalid = errors.New("roster: invalid recovery state")
	ErrMissing         = fmt.Errorf("%w: missing roster recovery state", ErrRecoveryInvalid)
	ErrCheckpoint      = fmt.Errorf("%w: corrupt roster recovery checkpoint", ErrRecoveryInvalid)
	ErrStorageRollback = fmt.Errorf("%w: roster storage rollback", ErrRecoveryInvalid)
	ErrStorageIdentity = fmt.Errorf("%w: roster storage identity mismatch", ErrRecoveryInvalid)
	ErrCorrupt         = fmt.Errorf("%w: roster storage does not match recovery state", ErrRecoveryInvalid)
)

const recoveryKind = "roster"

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
		return fmt.Errorf("%w: %v", ErrRecoveryInvalid, err)
	default:
		return err
	}
}

func recoveryConfig(dataDir, checkpointPath string, priv ed25519.PrivateKey) recoverystate.Config {
	return recoverystate.Config{
		Kind: recoveryKind, Dir: filepath.Join(dataDir, "roster"),
		CheckpointPath: checkpointPath, PrivateKey: priv,
	}
}

func recoveryHead(cur *Roster, raw []byte) recoverystate.Head {
	if cur == nil || len(raw) == 0 {
		return recoverystate.Head{Revision: 0, Count: 0, Digest: recoverystate.EmptyDigest()}
	}
	return recoverystate.Head{Revision: cur.Seq, Count: 0, Digest: mustHash(raw)}
}

// InitStoreRecovery explicitly initializes recovery state for a roster store,
// either new or migrated from an existing legacy store. It verifies the
// existing current roster and its stored history before signing the checkpoint
// that records the accepted sequence and digest. It refuses to overwrite an
// existing identity marker or checkpoint: re-initializing after loss would hide
// the loss.
func InitStoreRecovery(dataDir string, kr Keyring, checkpointPath string, priv ed25519.PrivateKey) (*Store, error) {
	rosterDir := filepath.Join(dataDir, "roster")
	if _, err := os.Lstat(checkpointPath); err == nil {
		return nil, os.ErrExist
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if _, err := os.Lstat(filepath.Join(rosterDir, ".storage-identity")); err == nil {
		return nil, ErrCheckpoint
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	s, err := OpenStore(dataDir, kr)
	if err != nil {
		return nil, err
	}
	cur, raw := s.Current()
	state, err := recoverystate.Init(recoveryConfig(dataDir, checkpointPath, priv), recoveryHead(cur, raw))
	if err != nil {
		return nil, mapRecoveryError(err)
	}
	s.recovery = state
	return s, nil
}

// OpenStoreRecovery opens a roster store whose recovery state was explicitly
// initialized. Missing stores or recovery files, changed identities, corrupt
// checkpoints, and restored older roster states are refused. A verified newer
// roster state ahead of the checkpoint is accepted only after the stored chain
// authenticates, then the checkpoint is advanced to it.
func OpenStoreRecovery(dataDir string, kr Keyring, checkpointPath string, priv ed25519.PrivateKey) (*Store, error) {
	rosterDir := filepath.Join(dataDir, "roster")
	if fi, err := os.Lstat(rosterDir); err != nil {
		if os.IsNotExist(err) {
			return nil, ErrMissing
		}
		return nil, err
	} else if !fi.IsDir() {
		return nil, ErrRecoveryInvalid
	}
	if fi, err := os.Lstat(filepath.Join(rosterDir, "history")); err != nil {
		if os.IsNotExist(err) {
			return nil, ErrMissing
		}
		return nil, err
	} else if !fi.IsDir() {
		return nil, ErrRecoveryInvalid
	}
	state, err := recoverystate.Open(recoveryConfig(dataDir, checkpointPath, priv))
	if err != nil {
		return nil, mapRecoveryError(err)
	}
	s, err := OpenStore(dataDir, kr)
	if err != nil {
		return nil, err
	}
	s.recovery = state
	if err := s.verifyRecoveryOnOpen(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) verifyRecoveryOnOpen() error {
	if s.recovery == nil {
		return nil
	}
	cur, raw := s.Current()
	head := recoveryHead(cur, raw)
	ahead, err := s.recovery.CheckHead(head)
	if err != nil {
		return mapRecoveryError(err)
	}
	if ahead {
		// Only an authenticated chain may advance the checkpoint. Explained
		// history problems (a re-baseline or a resolved fork) are allowed.
		if cur == nil {
			return ErrCorrupt
		}
		_, problems, err := s.VerifiedHistory()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrCorrupt, err)
		}
		for _, p := range problems {
			if !p.Explained {
				return fmt.Errorf("%w: %s", ErrCorrupt, p.Reason)
			}
		}
		if err := s.recovery.Advance(head); err != nil {
			return mapRecoveryError(err)
		}
		return nil
	}
	return mapRecoveryError(s.recovery.Sync())
}

// verifyRecoveryBeforeWriteLocked proves the checkpoint is current and matches
// this handle before a mutation publishes anything. It also heals a checkpoint
// left behind a verified in-memory roster after an interrupted checkpoint
// publication. Caller holds s.mu.
func (s *Store) verifyRecoveryBeforeWriteLocked() error {
	if s.recovery == nil {
		return nil
	}
	if err := s.recovery.VerifyHandle(); err != nil {
		return mapRecoveryError(err)
	}
	head := recoveryHead(s.cur, s.raw)
	ahead, err := s.recovery.CheckHead(head)
	if err != nil {
		return mapRecoveryError(err)
	}
	if ahead {
		if err := s.recovery.Advance(head); err != nil {
			return mapRecoveryError(err)
		}
	}
	return nil
}

// advanceRecoveryLocked moves the checkpoint to the published current roster.
// Caller holds s.mu.
func (s *Store) advanceRecoveryLocked() error {
	if s.recovery == nil {
		return nil
	}
	head := recoveryHead(s.cur, s.raw)
	ahead, err := s.recovery.CheckHead(head)
	if err != nil {
		return mapRecoveryError(err)
	}
	if !ahead {
		return nil
	}
	return mapRecoveryError(s.recovery.Advance(head))
}

// syncRecovery checks recovery state for an install that changed nothing, so a
// stale handle or restored store still fails closed instead of reporting a
// no-op success.
func (s *Store) syncRecovery() error {
	if s.recovery == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.verifyRecoveryBeforeWriteLocked()
}
