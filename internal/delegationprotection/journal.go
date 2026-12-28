package delegationprotection

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/jcs"
)

const maxJournalBytes = 64 << 20

// Store serializes access to the journal and its replayed indexes.
type Store struct {
	mu                            sync.Mutex
	dir, checkpointPath, lockPath string
	checkpointParent              os.FileInfo
	originalParent, originalDir   string
	lockInfo                      os.FileInfo
	priv                          ed25519.PrivateKey
	file                          *os.File
	size                          int64
	prefix                        hash.Hash
	head                          *Change
	digest                        string
	previous                      *Change
	accepted                      unsignedCheckpoint
	pending                       bool
	cleanupErr                    error
}

// CreateStore initializes new storage. Protect the checkpoint and key independently.
// After an initialization error retry CreateStore if no checkpoint was published,
// or OpenStore if it was. Never reinitialize a lost store.
func CreateStore(dir, checkpointPath string, priv ed25519.PrivateKey, initialRaw []byte) (*Store, error) {
	if !validPrivate(priv) {
		return nil, ErrInvalid
	}
	initial, err := Verify(initialRaw, priv.Public().(ed25519.PublicKey))
	if err != nil || initial.Revision != 1 {
		return nil, ErrInvalid
	}
	return openStore(dir, checkpointPath, priv, initial, true)
}

// OpenStore verifies existing storage and checkpoints a valid committed suffix.
func OpenStore(dir, checkpointPath string, priv ed25519.PrivateKey) (*Store, error) {
	return openStore(dir, checkpointPath, priv, nil, true)
}

// OpenStoreNoRecovery verifies existing storage like OpenStore, but refuses a
// journal ahead of its checkpoint with ErrRecoveryPending instead of
// publishing the checkpoint. Standalone and live paths outside the ordered
// recovery of section 5.2 must use it so a lagging checkpoint remains
// recovery evidence for a storage_recovery event.
func OpenStoreNoRecovery(dir, checkpointPath string, priv ed25519.PrivateKey) (*Store, error) {
	return openStore(dir, checkpointPath, priv, nil, false)
}

func checkFile(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return ErrMissing
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || !privateMode(info, 0600) {
		return fmt.Errorf("%w: unsafe file %s", ErrInvalid, path)
	}
	return nil
}

func openStore(dir, path string, priv ed25519.PrivateKey, initial *Change, advanceCheckpoint bool) (*Store, error) {
	create := initial != nil
	if dir == "" || path == "" || !validPrivate(priv) {
		return nil, ErrInvalid
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	originalDir := dir
	dir, err = realPath(dir)
	if err != nil {
		return nil, err
	}
	originalParent := filepath.Dir(path)
	parent, err := realPath(originalParent)
	if err != nil {
		return nil, err
	}
	path = filepath.Join(parent, filepath.Base(path))
	s := &Store{
		dir:            dir,
		originalDir:    originalDir,
		checkpointPath: path,
		originalParent: originalParent,
		lockPath:       filepath.Join(dir, ".lock"),
		priv:           bytes.Clone(priv),
		prefix:         sha256.New(),
	}
	journal := filepath.Join(dir, "protection.journal")
	if err := checkDirectory(dir, create); err != nil {
		return nil, err
	}
	if err := s.checkCheckpointLocation(create); err != nil {
		return nil, err
	}
	for _, name := range []string{journal, path} {
		if create {
			if _, err := os.Lstat(name); err == nil {
				return nil, os.ErrExist
			} else if !os.IsNotExist(err) {
				return nil, err
			}
		} else if err := checkFile(name); err != nil {
			return nil, err
		}
	}
	if create {
		if _, err := fsutil.CreateFileExclusive(s.lockPath, nil, 0600); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	if err := checkFile(s.lockPath); err != nil {
		return nil, err
	}
	s.lockInfo, err = os.Stat(s.lockPath)
	if err != nil {
		return nil, err
	}
	unlock, err := lockStore(s.lockPath)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := checkDirectory(dir, false); err != nil {
		return nil, err
	}
	if err := checkFile(s.lockPath); err != nil {
		return nil, err
	}
	if create {
		if err := s.initialize(journal, initial); err != nil {
			return nil, err
		}
	}
	if err := checkFile(journal); err != nil {
		return nil, err
	}
	s.file, err = os.OpenFile(journal, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	if err := s.checkFiles(); err != nil {
		s.file.Close()
		return nil, err
	}
	if err := s.replay(advanceCheckpoint); err != nil {
		s.file.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) initialize(journal string, initial *Change) error {
	if err := s.checkCheckpointLocation(true); err != nil {
		return err
	}
	// Recheck under the lock before assuming ownership of a new journal.
	for _, name := range []string{journal, s.checkpointPath} {
		if _, err := os.Lstat(name); err == nil {
			return os.ErrExist
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	raw, err := jcs.Marshal(initial)
	if err != nil {
		return err
	}
	s.head = initial
	s.digest, err = initial.Digest()
	if err != nil {
		return err
	}
	if _, err := fsutil.CreateFileExclusive(journal, append(raw, '\n'), 0600); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return errors.Join(err, removeGenesis(journal))
		}
		return err
	}
	if err := s.writeCheckpoint(true); err != nil {
		// An exclusive link can succeed before its directory sync fails.
		if _, statErr := os.Lstat(s.checkpointPath); os.IsNotExist(statErr) || errors.Is(err, os.ErrExist) {
			return errors.Join(err, removeGenesis(journal))
		}
		return err
	}
	return nil
}

func removeGenesis(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	_, err := fsutil.SyncDir(filepath.Dir(path))
	return err
}

// Close releases the journal handle.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	clear(s.priv)
	return err
}

func (s *Store) lock() (func(), error) {
	s.mu.Lock()
	if s.file == nil {
		s.mu.Unlock()
		return nil, os.ErrClosed
	}
	if err := checkFile(s.lockPath); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	release, err := lockStore(s.lockPath)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	unlock := func() { release(); s.mu.Unlock() }
	if err := s.checkCurrent(); err != nil {
		unlock()
		return nil, fmt.Errorf("reopen protection store: %w", err)
	}
	return unlock, nil
}

// Reject a replaced lock, a hard link to either data file or a redirected
// journal directory before relying on the cached state.
func (s *Store) checkFiles() error {
	if dir, err := realPath(s.originalDir); err != nil || dir != s.dir {
		return ErrInvalid
	}
	lock, err := os.Stat(s.lockPath)
	if err != nil || !os.SameFile(lock, s.lockInfo) {
		return ErrInvalid
	}
	journal, err := s.file.Stat()
	if err != nil {
		return err
	}
	if journal.Size() > maxJournalBytes {
		return ErrCorrupt
	}
	cp, err := os.Stat(s.checkpointPath)
	if errors.Is(err, os.ErrNotExist) {
		return ErrMissing
	}
	if err != nil {
		return err
	}
	if os.SameFile(lock, journal) || os.SameFile(lock, cp) || os.SameFile(cp, journal) {
		return ErrInvalid
	}
	return nil
}

func (s *Store) checkCurrent() error {
	if err := s.checkFiles(); err != nil {
		return err
	}
	if s.cleanupErr != nil {
		return s.cleanupErr
	}
	if err := checkDirectory(s.dir, false); err != nil {
		return err
	}
	if err := checkFile(s.file.Name()); err != nil {
		return err
	}
	info, err := s.file.Stat()
	if err != nil {
		return err
	}
	current, err := os.Stat(s.file.Name())
	if err != nil || !os.SameFile(info, current) || info.Size() != s.size {
		return ErrCorrupt
	}
	cp, err := s.readCheckpoint()
	if err != nil {
		return err
	}
	if cp.unsignedCheckpoint != s.accepted {
		return ErrCheckpoint
	}
	// Detect same-size edits before using cached bindings or signing a new head.
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(s.file, 0, s.size)); err != nil {
		return err
	}
	if !bytes.Equal(h.Sum(nil), s.prefix.Sum(nil)) {
		return ErrCorrupt
	}
	return nil
}

func (s *Store) replay(advanceCheckpoint bool) error {
	cp, err := s.readCheckpoint()
	if err != nil {
		return err
	}
	s.accepted = cp.unsignedCheckpoint
	s.head = nil
	s.previous = nil
	reader := bufio.NewReaderSize(s.file, MaxChangeBytes+1)
	for {
		line, err := reader.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 {
			break
		}
		if err == io.EOF || err == bufio.ErrBufferFull {
			return ErrCorrupt
		}
		if err != nil {
			return err
		}
		c, err := Verify(line[:len(line)-1], s.priv.Public().(ed25519.PublicKey))
		if err != nil || s.size+int64(len(line)) > maxJournalBytes || (s.head == nil && c.Revision != 1) || (s.head != nil && CheckSuccessor(s.head, c) != nil) {
			return fmt.Errorf("%w at byte %d", ErrCorrupt, s.size)
		}
		digest, err := c.Digest()
		if err != nil {
			return ErrCorrupt
		}
		s.advance(line, c, digest)
		if s.head.Revision == cp.Revision && s.digest != cp.Digest {
			return ErrCorrupt
		}
	}
	if s.head == nil || s.head.Revision < cp.Revision {
		return ErrStorageRollback
	}
	if s.head.Revision == cp.Revision {
		return s.syncCheckpointDir()
	}
	if !advanceCheckpoint {
		return ErrRecoveryPending
	}
	if err := fsutil.SyncFile(s.file); err != nil {
		return err
	}
	return s.writeCheckpoint(false)
}

func (s *Store) advance(line []byte, c *Change, digest string) {
	s.previous = s.head
	s.head = c
	s.digest = digest
	s.size += int64(len(line))
	s.prefix.Write(line)
}

func (s *Store) repair() error {
	if !s.pending {
		return nil
	}
	if err := s.writeCheckpoint(false); err != nil {
		return err
	}
	s.pending = false
	return nil
}

func (s *Store) rollbackAppend() error {
	s.cleanupErr = s.file.Truncate(s.size)
	if s.cleanupErr == nil {
		s.cleanupErr = fsutil.SyncFile(s.file)
	}
	return s.cleanupErr
}

// Current returns independent snapshots. Never fall back to disabled on error.
func (s *Store) Current() (*Change, *Selector, error) {
	unlock, err := s.lock()
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	if err := s.repair(); err != nil {
		return nil, nil, err
	}
	c := *s.head
	c.Rules = slices.Clone(c.Rules)
	selector, err := newSelector(&c)
	if err != nil {
		return nil, nil, err
	}
	return &c, selector, nil
}

func (s *Store) Require(op, kind, represented, destination string) (State, error) {
	_, selector, err := s.Current()
	if err != nil {
		return "", err
	}
	return selector.Resolve(op, kind, represented, destination)
}

type ApplyNotice struct {
	Revision         uint64
	Digest           string
	Applied, Current bool
	Downgrade        *DowngradeNotice
}

// Apply commits at journal sync. Callers must durably audit explicit changes
// and downgrades, including a non-nil applied notice returned with a checkpoint
// error. Exact retries repair publication and return the head transition's
// downgrade again so a crash before audit does not hide it; deduplicate audit
// evidence by revision and digest.
func (s *Store) Apply(raw []byte) (*ApplyNotice, error) {
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	c, err := Verify(raw, s.priv.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	digest, err := c.Digest()
	if err != nil {
		return nil, err
	}
	return s.applyLocked(raw, c, digest)
}

func (s *Store) applyLocked(raw []byte, c *Change, digest string) (*ApplyNotice, error) {
	notice := &ApplyNotice{Revision: c.Revision, Digest: digest, Current: true}
	if c.Revision < s.head.Revision {
		return nil, ErrStaleRevision
	}
	if c.Revision == s.head.Revision {
		if digest != s.digest {
			return nil, ErrConflict
		}
		if s.previous != nil {
			notice.Downgrade = Downgrade(s.previous, s.head)
		}
		return notice, s.repair()
	}
	if err := CheckSuccessor(s.head, c); err != nil {
		return nil, err
	}
	if s.size+int64(len(raw))+1 > maxJournalBytes {
		return nil, fmt.Errorf("%w: journal full", ErrInvalid)
	}
	if err := s.repair(); err != nil {
		return nil, err
	}
	line := append(bytes.Clone(raw), '\n')
	var err error
	if _, err = s.file.WriteAt(line, s.size); err == nil {
		err = fsutil.SyncFile(s.file)
	}
	if err != nil {
		return nil, errors.Join(err, s.rollbackAppend())
	}
	notice.Applied = true
	notice.Downgrade = Downgrade(s.head, c)
	s.advance(line, c, digest)
	s.pending = true
	return notice, s.repair()
}
