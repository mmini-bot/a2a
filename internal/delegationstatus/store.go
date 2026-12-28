package delegationstatus

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	stdhash "hash"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/ids"
)

var (
	ErrMissing  = errors.New("missing status storage")
	ErrCorrupt  = errors.New("corrupt status storage")
	ErrRollback = errors.New("status journal disagrees with checkpoint")
	ErrClosed   = errors.New("status store closed")
	ErrStorage  = errors.New("status storage failure")
)

// Store holds exclusive journal and checkpoint locks until Close or an I/O failure.
// The outer lock keeps readers out until the checkpoint is durable.
type Store struct {
	mu                     sync.Mutex
	lock                   *os.File
	syncCheckpoint         func(*os.File) error
	renameCheckpoint       func(string, string) error
	syncParent             func(string) (fsutil.Durability, error)
	a                      *Authority
	priv                   ed25519.PrivateKey
	file                   *os.File
	path                   string
	parent, checkpointInfo os.FileInfo
	head                   checkpoint
	size                   int64
	prefix                 stdhash.Hash
	accepted               []byte // Exact signed checkpoint, verified on open or signed locally.
}

// CreateStore requires separate, non-nested journal and checkpoint directories.
// Keep the checkpoint independently protected. Replacing both files with a
// matching older pair cannot be detected from these files alone.
// Keep checkpointPath+".lock" permanently in place, including after Close.
// Failed writes can leave .tmp-* files for offline recovery. Open ignores them.
func CreateStore(dir, checkpointPath string, priv ed25519.PrivateKey, cfg Config) (*Store, error) {
	return openStore(dir, checkpointPath, priv, cfg, true)
}

// OpenStore never creates missing storage. A malformed or truncated checkpoint
// returns ErrCorrupt. ErrRollback indicates disagreement with a verified checkpoint.
func OpenStore(dir, checkpointPath string, priv ed25519.PrivateKey, cfg Config) (*Store, error) {
	return openStore(dir, checkpointPath, priv, cfg, false)
}

func openStore(dir, path string, priv ed25519.PrivateKey, cfg Config, create bool) (*Store, error) {
	a, err := New(cfg)
	if err != nil || dir == "" || path == "" || len(priv) != ed25519.PrivateKeySize || !priv.Equal(ed25519.NewKeyFromSeed(priv.Seed())) {
		return nil, ErrInvalid
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	s := &Store{syncCheckpoint: fsutil.SyncFile, syncParent: fsutil.SyncDir, renameCheckpoint: os.Rename, prefix: sha256.New(), a: a, priv: bytes.Clone(priv), path: path}
	if err = s.start(filepath.Join(dir, "journal.jsonl"), create); err != nil {
		if s.file != nil {
			s.file.Close()
		}
		if s.lock != nil {
			s.lock.Close()
		}
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %w", ErrMissing, err)
		}
		if errors.Is(err, ErrInvalid) || errors.Is(err, ErrCorrupt) || errors.Is(err, ErrRollback) || errors.Is(err, ErrConflict) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", ErrStorage, err)
	}
	a.beforeChange = s.appendEntry
	return s, nil
}

func (s *Store) start(name string, create bool) error {
	if err := s.checkPaths(name, create); err != nil {
		return err
	}
	flags := os.O_RDWR
	if create {
		if fi, err := os.Lstat(name); err == nil {
			if !fi.Mode().IsRegular() {
				return ErrInvalid
			}
			return os.ErrExist
		} else if !os.IsNotExist(err) {
			return err
		}
		if err := ensureDir(filepath.Dir(name)); err != nil {
			return err
		}
		if err := ensureDir(filepath.Dir(s.path)); err != nil {
			return err
		}
		if err := s.checkPaths(name, true); err != nil {
			return err
		}
		flags |= os.O_CREATE | os.O_EXCL
	}
	if err := s.acquireLock(create); err != nil {
		return err
	}
	if err := s.checkPaths(name, create); err != nil {
		return err
	}
	f, err := os.OpenFile(name, flags, 0600)
	if err != nil {
		return err
	}
	s.file = f
	if err = lockJournal(f); err != nil {
		return fmt.Errorf("%w: journal lock: %w", ErrConflict, err)
	}
	if err = s.checkJournal(); err != nil {
		return err
	}
	if create {
		// Keep the exclusive descriptor locked through publication. A failed
		// creation leaves its journal in place so retries cannot reset it.
		line, err := s.header()
		if err != nil {
			return err
		}
		if _, err = f.Write(line); err != nil {
			return err
		}
		if err = fsutil.SyncFile(f); err != nil {
			return err
		}
		if _, err = fsutil.SyncDir(filepath.Dir(name)); err != nil {
			return err
		}
		s.advance(line)
		if err = s.writeCheckpoint(true); err != nil {
			return err
		}
		if err = s.checkPaths(name, false); err != nil {
			return err
		}
		return nil
	}
	cp, err := s.readCheckpoint()
	if err != nil {
		return err
	}
	return s.replay(cp)
}

func (s *Store) acquireLock(create bool) error {
	path := s.path + ".lock"
	var err error
	if create {
		s.lock, err = os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil && !os.IsExist(err) {
			return err
		}
	}
	if s.lock == nil {
		if _, err = privateFile(path); err != nil {
			return err
		}
		s.lock, err = os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			return err
		}
	}
	if err = lockJournal(s.lock); err != nil {
		return fmt.Errorf("%w: checkpoint lock: %w", ErrConflict, err)
	}
	if err = s.checkLock(); err != nil {
		return err
	}
	if create {
		_, err = fsutil.SyncDir(filepath.Dir(path))
	}
	return err
}

func (s *Store) checkLock() error {
	fi, err := privateFile(s.path + ".lock")
	if err != nil {
		return err
	}
	opened, err := s.lock.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(fi, opened) {
		return ErrInvalid
	}
	return nil
}

// Retry every ancestor sync because a previous attempt may have stopped
// after mkdir but before making that entry durable.
func ensureDir(dir string) error {
	parent := filepath.Dir(dir)
	if parent == dir {
		return nil
	}
	if err := ensureDir(parent); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		if err = os.Mkdir(dir, 0700); err != nil {
			return err
		}
		if err = os.Chmod(dir, 0700); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else if !fi.IsDir() {
		return ErrInvalid
	}
	_, err = fsutil.SyncDir(parent)
	return err
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return ErrClosed
	}
	return s.closeLocked()
}

func (s *Store) closeLocked() error {
	err := errors.Join(s.file.Close(), s.lock.Close())
	s.file = nil
	clear(s.priv)
	return err
}

// checkCurrent protects cached answers against path replacement, rollback
// and same-size edits while the store is open. Caller holds mu.
func (s *Store) checkCurrent() error {
	if s.file == nil {
		return ErrClosed
	}
	if err := s.validateStorage(); err != nil {
		_ = s.closeLocked()
		return fmt.Errorf("%w: %w", ErrStorage, err)
	}
	return nil
}

func (s *Store) validateStorage() error {
	if err := s.checkPaths(s.file.Name(), false); err != nil {
		return err
	}
	raw, err := s.checkpointBytes()
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, s.accepted) {
		return ErrCorrupt
	}
	return s.verifyJournal()
}

func (s *Store) verifyJournal() error {
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(s.file, 0, s.size)); err != nil {
		return err
	}
	if !bytes.Equal(h.Sum(nil), s.prefix.Sum(nil)) {
		return ErrCorrupt
	}
	return s.checkJournal()
}

func (s *Store) mutate(fn func(*Authority) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkCurrent(); err != nil {
		return err
	}
	old := s.head
	err := fn(s.a)
	if err == nil && old != s.head {
		if e := s.writeCheckpoint(false); e != nil {
			err = fmt.Errorf("%w: checkpoint: %w", ErrStorage, e)
		}
	}
	if errors.Is(err, ErrStorage) {
		_ = s.closeLocked()
	}
	return err
}

func (s *Store) RegisterCredential(raw []byte) (*Record, error) {
	var r *Record
	err := s.mutate(func(a *Authority) error {
		var e error
		r, e = a.RegisterCredential(raw)
		return e
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (s *Store) RevokeID(id string) error {
	return s.mutate(func(a *Authority) error { return a.RevokeID(id) })
}

func (s *Store) RevokeKID(kid string) error {
	return s.mutate(func(a *Authority) error { return a.RevokeKID(kid) })
}

func (s *Store) DisableAgent(agent string) error {
	return s.mutate(func(a *Authority) error { return a.DisableAgent(agent) })
}

// SetRuleEnabled persists the rule setting and returns any validation or storage error.
func (s *Store) SetRuleEnabled(enabled bool) error {
	return s.mutate(func(a *Authority) error { return a.setRuleEnabled(enabled) })
}

func (s *Store) SetHeads(h Heads) error {
	return s.mutate(func(a *Authority) error { return a.SetHeads(h) })
}

// CopyHeads returns the current heads or an error if storage cannot be verified.
func (s *Store) CopyHeads() (Heads, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkCurrent(); err != nil {
		return Heads{}, err
	}
	return s.a.CopyHeads(), nil
}

// RevocationSequence returns the sequence or an error if storage cannot be verified.
func (s *Store) RevocationSequence() (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkCurrent(); err != nil {
		return 0, err
	}
	return s.a.RevocationSequence(), nil
}

func (s *Store) StatusResponse(ctx context.Context, q *dx.StatusQuery, now time.Time) (*dx.StatusResponse, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := s.checkCurrent(); err != nil {
		return nil, err
	}
	return s.a.StatusResponse(ctx, q, now)
}

func (s *Store) SnapshotResponse(ctx context.Context, q *dx.SnapshotQuery, now time.Time) (*dx.SnapshotResponse, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := s.checkCurrent(); err != nil {
		return nil, err
	}
	return s.a.SnapshotResponse(ctx, q, now)
}

func (s *Store) RuleEnabled() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkCurrent(); err != nil {
		return false, err
	}
	return s.a.RuleEnabled(), nil
}

func (s *Store) RecordCount() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkCurrent(); err != nil {
		return 0, err
	}
	return s.a.RecordCount(), nil
}

// Config returns the immutable store configuration.
func (s *Store) Config() Config { return s.a.cfg }

// PreviewEntryDigest returns the digest of the status journal entry that the
// given mutation would append next, without mutating the store. The digest is
// the SHA-256 of the complete signed journal line including its newline, the
// same value used by the checkpoint hash chain.
func (s *Store) PreviewEntryDigest(kind string, value any) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkCurrent(); err != nil {
		return "", err
	}
	line, err := s.line(kind, value)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(line)), nil
}

// IsRevokedID reports whether the credential id is revoked.
func (s *Store) IsRevokedID(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkCurrent(); err != nil {
		return false, err
	}
	s.a.mu.RLock()
	defer s.a.mu.RUnlock()
	return s.a.revokedIDs[id], nil
}

// IsRevokedKID reports whether the key id is revoked.
func (s *Store) IsRevokedKID(kid string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkCurrent(); err != nil {
		return false, err
	}
	s.a.mu.RLock()
	defer s.a.mu.RUnlock()
	return s.a.revokedKIDs[kid], nil
}

// IsAgentDisabled reports whether the agent is disabled.
func (s *Store) IsAgentDisabled(agent string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkCurrent(); err != nil {
		return false, err
	}
	s.a.mu.RLock()
	defer s.a.mu.RUnlock()
	return s.a.disabledAgents[agent], nil
}

// CredentialRecordByID returns a registered credential record by id.
func (s *Store) CredentialRecordByID(id string) (*Record, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkCurrent(); err != nil {
		return nil, false, err
	}
	r, ok := s.a.CredentialRecordByID(id)
	return r, ok, nil
}

// CredentialByRequestID checks durable state before reconstructing a retry.
func (s *Store) CredentialByRequestID(requestID string) ([]byte, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkCurrent(); err != nil {
		return nil, "", err
	}
	return s.a.CredentialByRequestID(requestID)
}

// Eligibility classifies c at now in the fixed order: stale_heads,
// outside_validity (now outside [NotBefore, NotAfter)), refused with a cause
// (rule_disabled, credential_revoked, kid_revoked, agent_disabled), eligible.
func (s *Store) Eligibility(c *credential.CredentialV2, now time.Time) (Eligibility, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkCurrent(); err != nil {
		return Eligibility{}, err
	}
	a := s.a
	a.mu.RLock()
	defer a.mu.RUnlock()
	if c == nil || c.Domain != a.cfg.Domain || c.RuleID != a.cfg.RuleID || c.Issuer != a.cfg.Issuer {
		return Eligibility{}, ErrInvalid
	}
	start, err1 := ids.Parse(c.NotBefore)
	end, err2 := ids.Parse(c.NotAfter)
	if err1 != nil || err2 != nil || ids.Format(start) != c.NotBefore || ids.Format(end) != c.NotAfter {
		return Eligibility{}, ErrInvalid
	}
	if a.heads != (Heads{int64(c.RosterSeq), c.RosterDigest, int64(c.PolicySeq), c.PolicyDigest}) {
		return Eligibility{Status: EligibilityStaleHeads}, nil
	}
	if now.Before(start) || !now.Before(end) {
		return Eligibility{Status: EligibilityOutsideValidity}, nil
	}
	switch {
	case !a.enabled:
		return Eligibility{Status: EligibilityRefused, Cause: CauseRuleDisabled}, nil
	case a.revokedIDs[c.ID]:
		return Eligibility{Status: EligibilityRefused, Cause: CauseCredentialRevoked}, nil
	case a.revokedKIDs[c.IssuerKID] || a.revokedKIDs[c.CallerKID]:
		return Eligibility{Status: EligibilityRefused, Cause: CauseKIDRevoked}, nil
	case a.disabledAgents[c.SubjectAgent] || a.disabledAgents[c.RepresentedAgent] || a.disabledAgents[c.DestinationAgent]:
		return Eligibility{Status: EligibilityRefused, Cause: CauseAgentDisabled}, nil
	}
	return Eligibility{Status: EligibilityEligible}, nil
}

// CheckIssuance checks coverage, heads and revocations before challenge
// consumption. It maps only a refused eligibility to ErrRevoked; stale heads
// and an instant outside credential validity are distinct errors. The daemon
// serializes this check and registration with operator mutations.
func (s *Store) CheckIssuance(c *credential.CredentialV2, now time.Time) error {
	res, err := s.Eligibility(c, now)
	if err != nil {
		return err
	}
	switch res.Status {
	case EligibilityEligible:
		return nil
	case EligibilityRefused:
		return ErrRevoked
	case EligibilityStaleHeads:
		return ErrStaleHeads
	case EligibilityOutsideValidity:
		return ErrOutsideValidity
	default:
		return ErrInvalid
	}
}
