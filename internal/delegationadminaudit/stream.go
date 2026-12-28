// Every successful append checkpoints the head. Between journal sync and
// checkpoint publication, the new suffix lacks independent rollback evidence.
// Callers must protect the checkpoint directory and signing key independently.
// On a platform without directory sync (DurabilityJournalOnly), checkpoint
// publication relies on that platform's journal promise: a crash may undo the
// rename, so the previous signed checkpoint remains authoritative.
package delegationadminaudit

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

const MaxRecordBytes = 20 * 1024
const maxCheckpointBytes = 4 * 1024

// GenesisLink is the prev value of sequence 1 and the link of checkpoint 0.
const GenesisLink = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

var (
	ErrCorrupt      = fmt.Errorf("%w: corrupt audit stream", ErrInvalid)
	ErrRollback     = fmt.Errorf("%w: audit rollback", ErrInvalid)
	ErrMissing      = fmt.Errorf("%w: missing audit storage", ErrInvalid)
	ErrConflict     = fmt.Errorf("%w: duplicate audit event ID", ErrInvalid)
	ErrJournalAhead = fmt.Errorf("%w: admin audit journal ahead of checkpoint", ErrCorrupt)
)

// faultAfterJournalSync is a test seam simulating a process crash after an
// append has made its journal record durable but before the checkpoint is
// published. Nothing in production installs it.
var faultAfterJournalSync func(Record) error

// InjectFaultAfterJournalSync installs a fault seam that runs after a journal
// record is synced and before its checkpoint is published. The returned
// function restores the previous seam.
func InjectFaultAfterJournalSync(fn func(Record) error) (restore func()) {
	prev := faultAfterJournalSync
	faultAfterJournalSync = fn
	return func() { faultAfterJournalSync = prev }
}

type Record struct {
	Seq   uint64
	Prev  string
	Event Event
	Link  string
}

type wireRecord struct {
	Seq   uint64          `json:"seq"`
	Prev  string          `json:"prev"`
	Event json.RawMessage `json:"event"`
	Link  string          `json:"link"`
}

// chainLink hashes "delegation-admin-audit-v1\n" + decimal seq + "\n" + prev +
// "\n" + eventDigest, including both sha256: prefixes and no final newline.
func chainLink(prev string, seq uint64, eventDigest string) string {
	return digest([]byte(fmt.Sprintf("delegation-admin-audit-v1\n%d\n%s\n%s", seq, prev, eventDigest)))
}

type unsignedCheckpoint struct {
	V     int    `json:"v"`
	Seq   uint64 `json:"seq"`
	Link  string `json:"link"`
	KeyID string `json:"key_id"`
}
type checkpoint struct {
	unsignedCheckpoint
	Sig string `json:"sig"`
}

// Decode rejects duplicate names. Check the exact member set before Go's
// case-insensitive field matching, retaining original tokens for typed decoding.
func decodeObject(raw []byte, dst any, names ...string) error {
	v, err := jcs.Decode(raw)
	obj, ok := v.(map[string]any)
	if err != nil || !ok || len(obj) != len(names) {
		return ErrCorrupt
	}
	for _, name := range names {
		if obj[name] == nil {
			return ErrCorrupt
		}
	}
	if json.Unmarshal(raw, dst) != nil {
		return ErrCorrupt
	}
	return nil
}

func (s *Stream) readCheckpoint() (checkpoint, error) {
	var cp checkpoint
	if err := s.checkCheckpointLocation(false); err != nil {
		return cp, err
	}
	if err := checkFile(s.path); err != nil {
		return cp, err
	}
	if err := s.checkFiles(); err != nil {
		return cp, err
	}
	f, err := os.Open(s.path)
	if err != nil {
		return cp, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxCheckpointBytes+1))
	if err != nil {
		return cp, err
	}
	pub := s.priv.Public().(ed25519.PublicKey)
	if len(raw) > maxCheckpointBytes || decodeObject(raw, &cp, "v", "seq", "link", "key_id", "sig") != nil ||
		cp.V != 1 || cp.KeyID != identity.Fingerprint(pub) || !digestRE.MatchString(cp.Link) || (cp.Seq == 0 && cp.Link != GenesisLink) {
		return cp, ErrCorrupt
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(cp.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != cp.Sig {
		return cp, ErrCorrupt
	}
	msg, err := jcs.Marshal(cp.unsignedCheckpoint)
	if err != nil || !ed25519.Verify(pub, msg, sig) {
		return cp, ErrCorrupt
	}
	return cp, nil
}

func (s *Stream) writeCheckpoint(create bool) error {
	u := unsignedCheckpoint{1, s.head.Seq, s.head.Link, identity.Fingerprint(s.priv.Public().(ed25519.PublicKey))}
	msg, err := jcs.Marshal(u)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(checkpoint{u, base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, msg))})
	if err != nil {
		return err
	}
	if err = s.checkCheckpointLocation(create); err != nil {
		return err
	}
	write := fsutil.WriteFileAtomic
	if create {
		write = fsutil.CreateFileExclusive
	}
	if _, err = write(s.path, raw, 0600); err != nil {
		// A directory sync failure can leave the new signed head visible.
		if !create {
			if visible, e := s.readCheckpoint(); e == nil && visible.unsignedCheckpoint == u {
				s.cpSeq, s.cpLink = u.Seq, u.Link
			}
		}
		return err
	}
	s.cpSeq, s.cpLink = s.head.Seq, s.head.Link
	return nil
}

type eventIndexEntry struct {
	digest, reason string
}

// Stream serializes operations on one open journal.
type Stream struct {
	mu                               sync.Mutex
	dir, originalDir, originalParent string
	lockInfo, checkpointParent       os.FileInfo
	prefix                           hash.Hash
	file                             *os.File
	lockPath, path                   string
	priv                             ed25519.PrivateKey
	size                             int64
	head                             Record
	events                           map[string]eventIndexEntry
	cpSeq                            uint64
	cpLink                           string
	records                          []Record
}

// Create initializes a new journal and signed genesis checkpoint.
func Create(dir, checkpointPath string, priv ed25519.PrivateKey) (*Stream, error) {
	return openStream(dir, checkpointPath, priv, true, true)
}

// Open verifies existing storage and checkpoints any complete suffix.
func Open(dir, checkpointPath string, priv ed25519.PrivateKey) (*Stream, error) {
	return open(dir, checkpointPath, priv, true)
}

// OpenNoRecovery verifies existing storage like Open, but refuses a journal
// ahead of its checkpoint with ErrJournalAhead instead of publishing the
// checkpoint. Standalone and live paths outside the ordered recovery of
// section 5.2 must use it so a lagging checkpoint remains recovery evidence.
func OpenNoRecovery(dir, checkpointPath string, priv ed25519.PrivateKey) (*Stream, error) {
	return open(dir, checkpointPath, priv, false)
}

func open(dir, checkpointPath string, priv ed25519.PrivateKey, advanceCheckpoint bool) (*Stream, error) {
	s, err := openStream(dir, checkpointPath, priv, false, advanceCheckpoint)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrMissing
	}
	return s, err
}

func openStream(dir, path string, priv ed25519.PrivateKey, create, advanceCheckpoint bool) (*Stream, error) {
	if dir == "" || path == "" {
		return nil, invalid("storage path")
	}
	if len(priv) != ed25519.PrivateKeySize || !bytes.Equal(priv, ed25519.NewKeyFromSeed(priv.Seed())) {
		return nil, invalid("private key")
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
	s := &Stream{
		dir:            dir,
		originalDir:    originalDir,
		path:           path,
		originalParent: originalParent,
		lockPath:       filepath.Join(dir, "admin.lock"),
		priv:           bytes.Clone(priv),
		head:           Record{Link: GenesisLink},
		cpLink:         GenesisLink,
		events:         make(map[string]eventIndexEntry),
		prefix:         sha256.New(),
	}
	journal := filepath.Join(dir, "admin.journal")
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
	unlock, err := lockStream(s.lockPath)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err = checkDirectory(dir, false); err != nil {
		return nil, err
	}
	if create {
		if _, err = fsutil.CreateFileExclusive(journal, nil, 0600); err != nil {
			return nil, err
		}
		if err = s.writeCheckpoint(true); err != nil {
			// A directory sync can fail after publication. Keep both files in
			// that case, and only undo creation if the checkpoint is absent.
			if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
				removeErr := os.Remove(journal)
				_, syncErr := fsutil.SyncDir(dir)
				return nil, errors.Join(err, removeErr, syncErr)
			}
			return nil, err
		}
	}
	if err = checkFile(journal); err != nil {
		return nil, err
	}
	s.file, err = os.OpenFile(journal, os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	cp, err := s.readCheckpoint()
	if err == nil {
		s.cpSeq, s.cpLink = cp.Seq, cp.Link
		err = s.replay(cp, advanceCheckpoint)
	}
	if err != nil {
		s.file.Close()
		return nil, err
	}
	return s, nil
}

func (s *Stream) replay(cp checkpoint, advanceCheckpoint bool) error {
	reader := bufio.NewReaderSize(s.file, MaxRecordBytes+1)
	for {
		line, err := reader.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 {
			break
		}
		if err == io.EOF || err == bufio.ErrBufferFull || len(line) > MaxRecordBytes {
			return ErrCorrupt
		}
		if err != nil {
			return err
		}
		var w wireRecord
		if decodeObject(line, &w, "seq", "prev", "event", "link") != nil ||
			w.Seq != s.head.Seq+1 || w.Prev != s.head.Link || (w.Seq == cp.Seq && w.Link != cp.Link) {
			return ErrCorrupt
		}
		e, err := Parse(w.Event)
		if err != nil || s.events[e.EventID].digest != "" {
			return ErrCorrupt
		}
		eventDigest := digest(w.Event)
		if w.Link != chainLink(w.Prev, w.Seq, eventDigest) {
			return ErrCorrupt
		}
		s.head = Record{w.Seq, w.Prev, *e, w.Link}
		s.records = append(s.records, s.head)
		s.events[e.EventID] = eventIndexEntry{eventDigest, e.Reason}
		s.prefix.Write(line)
		s.size += int64(len(line))
	}
	if s.head.Seq < cp.Seq {
		return ErrRollback
	}
	if s.head.Seq > cp.Seq {
		if !advanceCheckpoint {
			return ErrJournalAhead
		}
		if err := fsutil.SyncFile(s.file); err != nil {
			return err
		}
		return s.writeCheckpoint(false)
	}
	if _, err := fsutil.SyncDir(filepath.Dir(s.path)); err != nil {
		return err
	}
	return nil
}

func (s *Stream) lockCurrent() (func(), error) {
	if s.file == nil {
		return nil, os.ErrClosed
	}
	if err := checkFile(s.lockPath); err != nil {
		return nil, err
	}
	unlock, err := lockStream(s.lockPath)
	if err != nil {
		return nil, err
	}
	if err = s.checkCurrent(); err != nil {
		unlock()
		return nil, fmt.Errorf("audit storage changed: reopen stream: %w", err)
	}
	return unlock, nil
}

func (s *Stream) checkCurrent() error {
	if err := checkDirectory(s.dir, false); err != nil {
		return err
	}
	if err := checkFile(s.file.Name()); err != nil {
		return err
	}
	opened, err := s.file.Stat()
	if err != nil {
		return err
	}
	info, err := os.Stat(s.file.Name())
	if err != nil {
		return err
	}
	if !os.SameFile(opened, info) || info.Size() != s.size {
		return ErrCorrupt
	}
	cp, err := s.readCheckpoint()
	if err != nil {
		return err
	}
	if cp.Seq != s.cpSeq || cp.Link != s.cpLink {
		return ErrCorrupt
	}
	// Verify the cached prefix before signing over any same-size edits.
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(s.file, 0, s.size)); err != nil {
		return err
	}
	if !bytes.Equal(h.Sum(nil), s.prefix.Sum(nil)) {
		return ErrCorrupt
	}
	return nil
}

// Append commits the journal before publishing the head. A checkpoint error
// leaves the event committed, so retrying its ID will report ErrConflict.
// Use SyncCheckpoint to retry publication. If truncating or syncing a failed
// append also fails, the handle closes and the journal must be reopened.
func (s *Stream) Append(e Event) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lockCurrent()
	if err != nil {
		return Record{}, err
	}
	defer unlock()
	raw, err := e.Canonical() // Includes Validate for direct Go callers.
	if err != nil {
		return Record{}, err
	}
	if len(raw) > MaxEventBytes {
		return Record{}, invalid("size limit")
	}
	if s.events[e.EventID].digest != "" {
		return Record{}, ErrConflict
	}
	seq, prev := s.head.Seq+1, s.head.Link
	eventDigest := digest(raw)
	link := chainLink(prev, seq, eventDigest)
	var line bytes.Buffer
	enc := json.NewEncoder(&line)
	enc.SetEscapeHTML(false)
	if err = enc.Encode(wireRecord{seq, prev, raw, link}); err != nil {
		return Record{}, err
	}
	if line.Len() > MaxRecordBytes {
		return Record{}, invalid("record size")
	}
	if _, err = s.file.Write(line.Bytes()); err == nil {
		err = fsutil.SyncFile(s.file)
	}
	if err != nil {
		rollback := s.file.Truncate(s.size)
		if rollback == nil {
			rollback = fsutil.SyncFile(s.file)
		}
		if rollback != nil {
			s.file.Close()
			s.file = nil
			return Record{}, fmt.Errorf("audit write failed (%w), rollback failed (%w): reopen stream", err, rollback)
		}
		return Record{}, err
	}
	s.head = Record{seq, prev, e, link}
	s.records = append(s.records, s.head)
	s.prefix.Write(line.Bytes())
	s.size += int64(line.Len())
	s.events[e.EventID] = eventIndexEntry{eventDigest, e.Reason}
	if faultAfterJournalSync != nil {
		if ferr := faultAfterJournalSync(s.head); ferr != nil {
			return Record{}, ferr
		}
	}
	if err = s.writeCheckpoint(false); err != nil {
		return Record{}, err
	}
	return s.head, nil
}

// SyncCheckpoint publishes a signed checkpoint for the journal head when an
// earlier append committed the event but its checkpoint write failed. The
// journal is synced before the checkpoint advances.
func (s *Stream) SyncCheckpoint() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lockCurrent()
	if err != nil {
		return err
	}
	defer unlock()
	if s.cpSeq == s.head.Seq {
		_, err := fsutil.SyncDir(filepath.Dir(s.path))
		return err
	}
	if err := fsutil.SyncFile(s.file); err != nil {
		return err
	}
	return s.writeCheckpoint(false)
}

// Records returns a snapshot of every committed record in journal order.
func (s *Stream) Records() ([]Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lockCurrent()
	if err != nil {
		return nil, err
	}
	defer unlock()
	return append([]Record(nil), s.records...), nil
}

// LookupDigest returns the canonical event digest for an exact event ID.
func (s *Stream) LookupDigest(eventID string) (string, bool, error) {
	digest, _, ok, err := s.LookupDigestAndReason(eventID)
	return digest, ok, err
}

// LookupDigestAndReason lets recovery reconstruct and check an expected
// event whose operator reason is stored only in the administrative stream.
func (s *Stream) LookupDigestAndReason(eventID string) (string, string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lockCurrent()
	if err != nil {
		return "", "", false, err
	}
	defer unlock()
	entry, ok := s.events[eventID]
	return entry.digest, entry.reason, ok, nil
}

// Head returns a snapshot of the last committed record.
func (s *Stream) Head() (*Record, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lockCurrent()
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	if s.head.Seq == 0 {
		return nil, false, nil
	}
	head := s.head
	return &head, true, nil
}

func (s *Stream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	return err
}
