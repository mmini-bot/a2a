package delegationavailability

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

const maxLine = 8 * 1024

type scope struct{ domain, issuer string }
type record struct {
	Seq        uint64 `json:"seq"`
	Domain     string `json:"domain"`
	Issuer     string `json:"issuer"`
	Revision   uint64 `json:"revocation_sequence"`
	RecordedAt string `json:"recorded_at"`
}

// Store serializes access to the journal and its replayed indexes.
type Store struct {
	mu                            sync.Mutex
	dir, checkpointPath, lockPath string
	checkpointParent              os.FileInfo
	originalParent                string
	priv                          ed25519.PrivateKey
	file                          *os.File
	size                          int64
	prefix                        hash.Hash
	seq                           uint64
	accepted                      unsignedCheckpoint
	pending                       bool
	cleanupErr                    error
	marks                         map[scope]uint64
}

// CreateStore initializes new storage. Protect the checkpoint and key independently.
// After an initialization error retry CreateStore if no checkpoint was published,
// or OpenStore if it was. Never reinitialize a lost store.
func CreateStore(dir, checkpointPath string, priv ed25519.PrivateKey) (*Store, error) {
	return openStore(dir, checkpointPath, priv, true)
}

// OpenStore verifies existing storage and checkpoints a valid committed suffix.
func OpenStore(dir, checkpointPath string, priv ed25519.PrivateKey) (*Store, error) {
	return openStore(dir, checkpointPath, priv, false)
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

func openStore(dir, path string, priv ed25519.PrivateKey, create bool) (*Store, error) {
	if dir == "" || path == "" || len(priv) != ed25519.PrivateKeySize || !bytes.Equal(priv, ed25519.NewKeyFromSeed(priv.Seed())) {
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
		checkpointPath: path,
		originalParent: originalParent,
		lockPath:       filepath.Join(dir, ".lock"),
		priv:           bytes.Clone(priv),
		prefix:         sha256.New(),
		marks:          make(map[scope]uint64),
	}
	journal := filepath.Join(dir, "revocation.journal")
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
		if err := s.initialize(journal); err != nil {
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
	if err := s.replay(); err != nil {
		s.file.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) initialize(journal string) error {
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
	if _, err := fsutil.CreateFileExclusive(journal, nil, 0600); err != nil {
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
		return nil, fmt.Errorf("reopen revocation store: %w", err)
	}
	return unlock, nil
}

func (s *Store) checkCurrent() error {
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

func (s *Store) replay() error {
	cp, err := s.readCheckpoint()
	if err != nil {
		return err
	}
	s.accepted = cp.unsignedCheckpoint
	reader := bufio.NewReaderSize(s.file, maxLine+1)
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
		if !s.accept(line[:len(line)-1]) {
			return fmt.Errorf("%w at byte %d", ErrCorrupt, s.size)
		}
		s.advance(line)
		if s.seq == cp.Seq && s.digest() != cp.Digest {
			return ErrCorrupt
		}
	}
	if s.seq < cp.Seq {
		return ErrStorageRollback
	}
	if s.seq == cp.Seq {
		return s.syncCheckpointDir()
	}
	if err := fsutil.SyncFile(s.file); err != nil {
		return err
	}
	return s.writeCheckpoint(false)
}

func (s *Store) advance(line []byte) {
	s.seq++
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

func validScope(domain, issuer string) bool {
	return identity.ValidNodeID(issuer) && domain != "" && len(domain) <= 128 && utf8.ValidString(domain) && strings.IndexFunc(domain, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) < 0
}

// HighWater returns zero for an unrecorded domain and issuer.
func (s *Store) HighWater(domain, issuer string) (uint64, error) {
	if !validScope(domain, issuer) {
		return 0, ErrInvalid
	}
	unlock, err := s.lock()
	if err != nil {
		return 0, err
	}
	defer unlock()
	if err := s.repair(); err != nil {
		return 0, err
	}
	return s.marks[scope{domain, issuer}], nil
}

// Advance compares and persists under one lock. Equal revisions also finish
// checkpoint publication after a previous caller saw a persistence error.
func (s *Store) Advance(domain, issuer string, sequence uint64, at time.Time) error {
	if !validScope(domain, issuer) || sequence >= 1<<53 || at.IsZero() || at.Year() > 9999 {
		return ErrInvalid
	}
	stamp := ids.Format(at)
	parsed, err := ids.Parse(stamp)
	if err != nil || parsed.IsZero() || ids.Format(parsed) != stamp {
		return ErrInvalid
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	key := scope{domain, issuer}
	current := s.marks[key]
	if sequence < current {
		return ErrStaleSequence
	}
	if sequence == current {
		return s.repair()
	}
	if s.seq+1 >= 1<<53 {
		return ErrCorrupt
	}
	entry := record{s.seq + 1, domain, issuer, sequence, stamp}
	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if len(line) > maxLine {
		return ErrInvalid
	}
	if err := s.repair(); err != nil {
		return err
	}
	if err := s.checkCheckpointLocation(false); err != nil {
		return err
	}
	line = append(line, '\n')
	if _, err = s.file.WriteAt(line, s.size); err == nil {
		err = fsutil.SyncFile(s.file)
	}
	if err != nil {
		return errors.Join(err, s.rollbackAppend())
	}
	s.advance(line)
	s.marks[key] = sequence
	s.pending = true
	return s.repair()
}

func (s *Store) rollbackAppend() error {
	s.cleanupErr = s.file.Truncate(s.size)
	if s.cleanupErr == nil {
		s.cleanupErr = fsutil.SyncFile(s.file)
	}
	return s.cleanupErr
}

func exactObject(m any, keys []string) bool {
	obj, ok := m.(map[string]any)
	if !ok || len(obj) != len(keys) {
		return false
	}
	for _, key := range keys {
		if obj[key] == nil {
			return false
		}
	}
	return true
}

func (s *Store) accept(line []byte) bool {
	v, err := jcs.Decode(line)
	var e record
	if err != nil || !exactObject(v, []string{"seq", "domain", "issuer", "revocation_sequence", "recorded_at"}) || json.Unmarshal(line, &e) != nil || e.Seq != s.seq+1 || !validScope(e.Domain, e.Issuer) || e.Revision >= 1<<53 {
		return false
	}
	at, err := ids.Parse(e.RecordedAt)
	if err != nil || at.IsZero() || ids.Format(at) != e.RecordedAt {
		return false
	}
	key := scope{e.Domain, e.Issuer}
	old, ok := s.marks[key]
	if !ok && e.Revision == 0 {
		return false
	}
	if ok && old >= e.Revision {
		return false
	}
	s.marks[key] = e.Revision
	return true
}
