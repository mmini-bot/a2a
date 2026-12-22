// Every successful append checkpoints the head. Between journal sync and
// checkpoint publication, the new suffix lacks independent rollback evidence.
// Callers must protect the checkpoint directory and signing key independently.
// On a platform without directory sync (DurabilityJournalOnly), checkpoint
// publication relies on that platform's journal promise: a crash may undo the
// rename, so the previous signed checkpoint remains authoritative.
package delegationaudit

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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
	ErrCorrupt  = fmt.Errorf("%w: corrupt audit stream", ErrInvalid)
	ErrRollback = fmt.Errorf("%w: audit rollback", ErrInvalid)
	ErrMissing  = fmt.Errorf("%w: missing audit storage", ErrInvalid)
	ErrConflict = fmt.Errorf("%w: duplicate audit event ID", ErrInvalid)
)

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

// chainLink hashes "delegation-audit-v1\n" + decimal seq + "\n" + prev +
// "\n" + eventDigest, including both sha256: prefixes and no final newline.
func chainLink(prev string, seq uint64, eventDigest string) string {
	return digest([]byte(fmt.Sprintf("delegation-audit-v1\n%d\n%s\n%s", seq, prev, eventDigest)))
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
	write := fsutil.WriteFileAtomic
	if create {
		write = fsutil.CreateFileExclusive
	}
	if _, err = write(s.path, raw, 0600); err != nil {
		return err
	}
	s.cpSeq, s.cpLink = s.head.Seq, s.head.Link
	return nil
}

// Stream serializes operations on one open journal.
type Stream struct {
	mu             sync.Mutex
	file           *os.File
	lockPath, path string
	priv           ed25519.PrivateKey
	size           int64
	head           Record
	digests        map[string]string
	cpSeq          uint64
	cpLink         string
}

// Create initializes a new journal and signed genesis checkpoint.
func Create(dir, checkpointPath string, priv ed25519.PrivateKey) (*Stream, error) {
	return openStream(dir, checkpointPath, priv, true)
}

// Open verifies existing storage and checkpoints any complete suffix.
func Open(dir, checkpointPath string, priv ed25519.PrivateKey) (*Stream, error) {
	s, err := openStream(dir, checkpointPath, priv, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrMissing
	}
	return s, err
}

func openStream(dir, path string, priv ed25519.PrivateKey, create bool) (*Stream, error) {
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
	parent := filepath.Dir(path)
	if dir == parent {
		return nil, invalid("checkpoint directory")
	}
	s := &Stream{
		lockPath: filepath.Join(dir, "audit.lock"),
		path:     path,
		priv:     bytes.Clone(priv),
		digests:  make(map[string]string),
		head:     Record{Link: GenesisLink},
		cpLink:   GenesisLink,
	}
	if create {
		// Let fsutil durably create any missing journal directory ancestors.
		if _, err = fsutil.CreateFileExclusive(s.lockPath, nil, 0600); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	unlock, err := lockStream(s.lockPath)
	if err != nil {
		return nil, err
	}
	defer unlock()
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	other, err := os.Stat(parent)
	if err == nil && os.SameFile(info, other) {
		return nil, invalid("checkpoint directory")
	}
	if err != nil && (!create || !errors.Is(err, os.ErrNotExist)) {
		return nil, err
	}
	journal := filepath.Join(dir, "audit.journal")
	if create {
		if _, err = os.Lstat(path); err == nil {
			return nil, os.ErrExist
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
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
	s.file, err = os.OpenFile(journal, os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	cp, err := s.readCheckpoint()
	if err == nil {
		s.cpSeq, s.cpLink = cp.Seq, cp.Link
		err = s.replay(cp)
	}
	if err != nil {
		s.file.Close()
		return nil, err
	}
	return s, nil
}

func (s *Stream) replay(cp checkpoint) error {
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
		if err != nil || s.digests[e.EventID] != "" {
			return ErrCorrupt
		}
		raw, err := e.Canonical()
		eventDigest := digest(raw)
		if err != nil || !bytes.Equal(raw, w.Event) || w.Link != chainLink(w.Prev, w.Seq, eventDigest) {
			return ErrCorrupt
		}
		s.head = Record{w.Seq, w.Prev, *e, w.Link}
		s.digests[e.EventID] = eventDigest
		s.size += int64(len(line))
	}
	if s.head.Seq < cp.Seq {
		return ErrRollback
	}
	if s.head.Seq > cp.Seq {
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
	unlock, err := lockStream(s.lockPath)
	if err != nil {
		return nil, err
	}
	opened, err := s.file.Stat()
	if err != nil {
		unlock()
		return nil, err
	}
	info, err := os.Stat(s.file.Name())
	if err == nil && (!os.SameFile(opened, info) || info.Size() != s.size) {
		err = errors.New("audit journal changed: reopen stream")
	}
	if err != nil {
		unlock()
		return nil, err
	}
	cp, err := s.readCheckpoint()
	if err != nil || cp.Seq != s.cpSeq || cp.Link != s.cpLink {
		unlock()
		return nil, errors.New("audit checkpoint changed: reopen stream")
	}
	return unlock, nil
}

// Append commits the journal before publishing the head. A checkpoint error
// leaves the event committed, so retrying its ID will report ErrConflict.
// A checkpoint write error may happen after its rename (for example a failed
// directory sync); the on-disk checkpoint can then be ahead of the tracked
// state and the stream must be closed and reopened before further calls.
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
	if s.digests[e.EventID] != "" {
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
	s.size += int64(line.Len())
	s.digests[e.EventID] = eventDigest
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
		return nil
	}
	if err := fsutil.SyncFile(s.file); err != nil {
		return err
	}
	return s.writeCheckpoint(false)
}

// LookupDigest returns the canonical event digest for an exact event ID.
func (s *Stream) LookupDigest(eventID string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lockCurrent()
	if err != nil {
		return "", false, err
	}
	defer unlock()
	d, ok := s.digests[eventID]
	return d, ok, nil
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
