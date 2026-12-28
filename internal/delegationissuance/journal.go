package delegationissuance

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
	"sync"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/jcs"
)

const maxLine = 8 * 1024

type header struct {
	Seq  uint64 `json:"seq"`
	Kind string `json:"kind"`
}
type challengeEntry struct {
	header
	Challenge ChallengeRecord `json:"challenge"`
}
type consumedEntry struct {
	header
	consumedMarker
}
type issuanceEntry struct {
	header
	IssuanceRecord
}
type refusedEntry struct {
	header
	RefusalRecord
}

// mutation identifies the committed operation awaiting checkpoint publication.
type mutation struct{ kind, key string }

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
	pending                       mutation
	retries                       map[mutation]struct{} // Failed acknowledgments survive unrelated checkpoint repairs.
	cleanupErr                    error
	challenges                    map[string]ChallengeRecord
	consumed                      map[string]bool
	issuances                     map[string]IssuanceRecord
	refusals                      map[string]RefusalRecord
	refusedChallenges             map[string]bool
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
		dir:               dir,
		checkpointPath:    path,
		originalParent:    originalParent,
		lockPath:          filepath.Join(dir, ".lock"),
		priv:              bytes.Clone(priv),
		prefix:            sha256.New(),
		retries:           make(map[mutation]struct{}),
		challenges:        make(map[string]ChallengeRecord),
		consumed:          make(map[string]bool),
		issuances:         make(map[string]IssuanceRecord),
		refusals:          make(map[string]RefusalRecord),
		refusedChallenges: make(map[string]bool),
	}
	journal := filepath.Join(dir, "issuance.journal")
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
	if err := checkFile(s.lockPath); err != nil && !errors.Is(err, ErrMissing) {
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
	s.retries = nil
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
		return nil, fmt.Errorf("reopen issuance store: %w", err)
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
	if s.pending.kind == "" {
		return nil
	}
	if err := s.writeCheckpoint(false); err != nil {
		return err
	}
	s.pending = mutation{}
	return nil
}

func (s *Store) commit(op mutation, entry any, publish func()) error {
	if s.seq+1 == 0 {
		return ErrCorrupt
	}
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
	publish()
	s.pending = op
	if err := s.repair(); err != nil {
		s.retries[op] = struct{}{}
		return err
	}
	return nil
}

func (s *Store) needsAck(op mutation) bool {
	_, retry := s.retries[op]
	return retry || s.pending == op
}

func (s *Store) acknowledge(op mutation) error {
	if err := s.repair(); err != nil {
		return err
	}
	delete(s.retries, op)
	return nil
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

var challengeFields = []string{
	"domain", "issuer_kid", "roster_seq", "roster_digest", "policy_seq", "policy_digest",
	"challenge", "issuer", "rule_id", "caller_kid", "subject_node", "subject_agent",
	"request_id", "request_digest", "action_digest", "client_nonce", "issued_at", "not_after",
}

// accept checks exact names before typed decoding and applies one legal transition.
func (s *Store) accept(line []byte) bool {
	v, err := jcs.Decode(line)
	obj, ok := v.(map[string]any)
	var h header
	if err != nil || !ok || json.Unmarshal(line, &h) != nil || h.Seq == 0 || h.Seq != s.seq+1 {
		return false
	}
	switch h.Kind {
	case "challenge":
		var e challengeEntry
		if !exactObject(obj, []string{"seq", "kind", "challenge"}) || !exactObject(obj["challenge"], challengeFields) || json.Unmarshal(line, &e) != nil {
			return false
		}
		ch := e.Challenge
		if _, exists := s.challenges[ch.Challenge]; exists || validateChallenge(ch) != nil {
			return false
		}
		s.challenges[ch.Challenge] = ch
	case "consumed":
		var e consumedEntry
		if !exactObject(obj, []string{"seq", "kind", "challenge", "request_id", "consumed_at"}) || json.Unmarshal(line, &e) != nil {
			return false
		}
		ch, exists := s.challenges[e.Challenge]
		when, err := parseTimestamp(e.ConsumedAt)
		if !exists || s.consumed[e.Challenge] || s.refusedChallenges[e.Challenge] || s.refusals[ch.RequestID].RequestID != "" || e.RequestID != ch.RequestID || err != nil || validTime(ch, when) != nil {
			return false
		}
		s.consumed[e.Challenge] = true
	case "issuance":
		var e issuanceEntry
		if !exactObject(obj, []string{"seq", "kind", "request_id", "request_digest", "challenge", "action_digest", "recorded_at"}) || json.Unmarshal(line, &e) != nil {
			return false
		}
		ch, exists := s.challenges[e.Challenge]
		_, duplicate := s.issuances[e.RequestID]
		_, refused := s.refusals[e.RequestID]
		_, err := parseTimestamp(e.RecordedAt)
		if !exists || duplicate || refused || s.refusedChallenges[e.Challenge] || !s.consumed[e.Challenge] || e.RequestID != ch.RequestID || e.ActionDigest != ch.ActionDigest || !digestRe.MatchString(e.RequestDigest) || err != nil {
			return false
		}
		s.issuances[e.RequestID] = e.IssuanceRecord
	case "refused":
		var e refusedEntry
		if !exactObject(obj, []string{"seq", "kind", "request_id", "request_digest", "challenge", "cause", "refused_at"}) || json.Unmarshal(line, &e) != nil {
			return false
		}
		ch, exists := s.challenges[e.Challenge]
		when, err := parseTimestamp(e.RefusedAt)
		_, duplicate := s.refusals[e.RequestID]
		_, issued := s.issuances[e.RequestID]
		if !exists || duplicate || issued || s.consumed[e.Challenge] || s.refusedChallenges[e.Challenge] ||
			e.RequestID != ch.RequestID || validateRefusal(e.RefusalRecord) != nil || err != nil || validTime(ch, when) != nil {
			return false
		}
		s.refusals[e.RequestID] = e.RefusalRecord
		s.refusedChallenges[e.Challenge] = true
	default:
		return false
	}
	return true
}
