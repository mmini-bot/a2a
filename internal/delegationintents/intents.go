// Package delegationintents is the sender's durable intent journal: an
// append-only, node-checkpointed journal of sender intent records. Slice 2
// creates the store and its signed genesis checkpoint; later slices extend the
// entry validation with the intent state machine.
package delegationintents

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
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

const (
	maxLine            = 64 << 10
	maxCheckpointBytes = 4 * 1024
)

// GenesisDigest is the digest of an empty intent journal, the value in the
// signed genesis checkpoint at sequence zero.
const GenesisDigest = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

var (
	ErrInvalid         = errors.New("invalid intent journal state")
	ErrCorrupt         = fmt.Errorf("%w: corrupt intent journal", ErrInvalid)
	ErrMissing         = fmt.Errorf("%w: missing intent journal storage", ErrInvalid)
	ErrStorageRollback = fmt.Errorf("%w: intent journal storage rollback", ErrInvalid)
	ErrCheckpoint      = fmt.Errorf("%w: corrupt intent journal checkpoint", ErrInvalid)
)

// Entry is one canonical intent journal line. Later slices add validated
// intent payload types; the store owns sequence numbering and checkpointing.
type Entry struct {
	Seq     uint64          `json:"seq"`
	Kind    string          `json:"kind"`
	Payload json.RawMessage `json:"payload"`
	Sig     string          `json:"sig"`
}

func entryObject(e Entry) (map[string]any, error) {
	payload, err := jcs.Decode(e.Payload)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"seq":     json.Number(strconv.FormatUint(e.Seq, 10)),
		"kind":    e.Kind,
		"payload": payload,
		"sig":     e.Sig,
	}, nil
}

func unsignedEntryBytes(e Entry) ([]byte, error) {
	payload, err := jcs.Decode(e.Payload)
	if err != nil {
		return nil, err
	}
	return jcs.Encode(map[string]any{
		"seq":     json.Number(strconv.FormatUint(e.Seq, 10)),
		"kind":    e.Kind,
		"payload": payload,
	})
}

func encodeEntry(e Entry) ([]byte, error) {
	obj, err := entryObject(e)
	if err != nil {
		return nil, err
	}
	return jcs.Encode(obj)
}

func signEntry(e Entry, priv ed25519.PrivateKey) (Entry, error) {
	body, err := unsignedEntryBytes(e)
	if err != nil {
		return Entry{}, err
	}
	e.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	return e, nil
}

type unsignedCheckpoint struct {
	V      int    `json:"v"`
	Seq    uint64 `json:"seq"`
	Digest string `json:"digest"`
	KeyID  string `json:"key_id"`
}
type checkpoint struct {
	unsignedCheckpoint
	Sig string `json:"sig"`
}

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
	entries                       []Entry
	idx                           *journalIndex
}

// Create initializes a new empty intent journal and its signed genesis
// checkpoint. Protect the checkpoint and node key independently.
func Create(dir, checkpointPath string, priv ed25519.PrivateKey) (*Store, error) {
	return openStore(dir, checkpointPath, priv, true)
}

// CreateStore is an alias for Create matching the other journal stores.
func CreateStore(dir, checkpointPath string, priv ed25519.PrivateKey) (*Store, error) {
	return Create(dir, checkpointPath, priv)
}

// Open verifies existing storage and checkpoints a committed suffix.
func Open(dir, checkpointPath string, priv ed25519.PrivateKey) (*Store, error) {
	return openStore(dir, checkpointPath, priv, false)
}

// OpenStore is an alias for Open matching the other journal stores.
func OpenStore(dir, checkpointPath string, priv ed25519.PrivateKey) (*Store, error) {
	return Open(dir, checkpointPath, priv)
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
		idx:            newIndex(),
	}
	journal := filepath.Join(dir, "intents.journal")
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
		return nil, fmt.Errorf("reopen intent journal: %w", err)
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
		if err == io.EOF || err == bufio.ErrBufferFull || len(line) == 0 || len(line) > maxLine || line[len(line)-1] != '\n' {
			return ErrCorrupt
		}
		if err != nil {
			return err
		}
		raw := bytes.TrimSuffix(line, []byte{'\n'})
		pub := s.priv.Public().(ed25519.PublicKey)
		e, ok := decodeEntry(raw, pub)
		if !ok || e.Seq != s.seq+1 {
			return fmt.Errorf("%w at byte %d", ErrCorrupt, s.size)
		}
		if err := s.idx.apply(e, digestBytes(raw), pub); err != nil {
			return fmt.Errorf("%w at byte %d: %v", ErrCorrupt, s.size, err)
		}
		s.entries = append(s.entries, e)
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

func validKind(kind string) bool {
	return kind != "" && len(kind) <= 64 && utf8.ValidString(kind) &&
		strings.IndexFunc(kind, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

func canonicalPayload(payload any) (json.RawMessage, error) {
	var raw []byte
	switch v := payload.(type) {
	case []byte:
		raw = v
	case json.RawMessage:
		raw = v
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	value, err := jcs.Decode(raw)
	if err != nil {
		return nil, err
	}
	canonical, err := jcs.Encode(value)
	if err != nil {
		return nil, err
	}
	return canonical, nil
}

func decodeEntry(line []byte, pub ed25519.PublicKey) (Entry, bool) {
	var e Entry
	if len(pub) != ed25519.PublicKeySize {
		return e, false
	}
	canonical, err := jcs.Transform(line)
	if err != nil || !bytes.Equal(canonical, line) {
		return e, false
	}
	v, err := jcs.Decode(line)
	obj, ok := v.(map[string]any)
	if err != nil || !ok || len(obj) != 4 || obj["seq"] == nil || obj["kind"] == nil || obj["payload"] == nil || obj["sig"] == nil {
		return e, false
	}
	if json.Unmarshal(line, &e) != nil || !validKind(e.Kind) || len(e.Payload) == 0 {
		return e, false
	}
	pv, err := jcs.Decode(e.Payload)
	if err != nil {
		return e, false
	}
	canonicalPayload, err := jcs.Encode(pv)
	if err != nil || !bytes.Equal(canonicalPayload, e.Payload) {
		return e, false
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(e.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != e.Sig {
		return e, false
	}
	body, err := unsignedEntryBytes(e)
	if err != nil || !ed25519.Verify(pub, body, sig) {
		return e, false
	}
	return e, true
}

func (s *Store) accept(line []byte) bool {
	raw := bytes.TrimSuffix(line, []byte{'\n'})
	pub := s.priv.Public().(ed25519.PublicKey)
	e, ok := decodeEntry(raw, pub)
	if !ok || e.Seq != s.seq+1 {
		return false
	}
	return validateTypedEntry(e, pub) == nil
}

// Append appends one canonical journal entry and updates the signed checkpoint.
// The payload is canonicalized as JCS before writing.
func (s *Store) Append(kind string, payload any) (uint64, error) {
	if !validKind(kind) {
		return 0, fmt.Errorf("%w: intent entry kind", ErrInvalid)
	}
	rawPayload, err := canonicalPayload(payload)
	if err != nil {
		return 0, fmt.Errorf("%w: intent payload: %v", ErrInvalid, err)
	}
	unlock, err := s.lock()
	if err != nil {
		return 0, err
	}
	defer unlock()
	if err := s.repair(); err != nil {
		return 0, err
	}
	entry, err := signEntry(Entry{Seq: s.seq + 1, Kind: kind, Payload: rawPayload}, s.priv)
	if err != nil {
		return 0, fmt.Errorf("%w: intent entry: %v", ErrInvalid, err)
	}
	line, err := encodeEntry(entry)
	if err != nil {
		return 0, fmt.Errorf("%w: intent entry: %v", ErrInvalid, err)
	}
	// maxLine is the inclusive record size including the terminating newline.
	if len(line)+1 > maxLine {
		return 0, ErrInvalid
	}
	pub := s.priv.Public().(ed25519.PublicKey)
	if err := validateTypedEntry(entry, pub); err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	entryDigest := digestBytes(line)
	if err := s.idx.validateTransition(entry, entryDigest, pub); err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if err := s.checkCheckpointLocation(false); err != nil {
		return 0, err
	}
	line = append(line, '\n')
	if _, err = s.file.WriteAt(line, s.size); err == nil {
		err = fsutil.SyncFile(s.file)
	}
	if err != nil {
		return 0, errors.Join(err, s.rollbackAppend())
	}
	if err := s.idx.apply(entry, entryDigest, pub); err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	s.entries = append(s.entries, entry)
	s.advance(line)
	s.pending = true
	if err := s.repair(); err != nil {
		return 0, err
	}
	return entry.Seq, nil
}

// Entries returns copies of all journal entries in sequence order.
func (s *Store) Entries() ([]Entry, error) {
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.repair(); err != nil {
		return nil, err
	}
	out := make([]Entry, len(s.entries))
	copy(out, s.entries)
	return out, nil
}

// Intent returns a copy of the rebuilt state of one request id.
func (s *Store) Intent(requestID string) (*Intent, error) {
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.repair(); err != nil {
		return nil, err
	}
	return cloneIntent(s.idx.intents[requestID]), nil
}

// Intents returns copies of all intents in request-id order.
func (s *Store) Intents() ([]*Intent, error) {
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.repair(); err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(s.idx.intents))
	for k := range s.idx.intents {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*Intent, 0, len(keys))
	for _, k := range keys {
		out = append(out, cloneIntent(s.idx.intents[k]))
	}
	return out, nil
}

// LatestByLogical returns the most recent intent with logical digest L.
func (s *Store) LatestByLogical(logical string) (string, bool, error) {
	unlock, err := s.lock()
	if err != nil {
		return "", false, err
	}
	defer unlock()
	if err := s.repair(); err != nil {
		return "", false, err
	}
	var bestID string
	var bestSeq uint64
	for id, i := range s.idx.intents {
		if i.LogicalDigest == logical && i.FirstSeq >= bestSeq {
			if bestSeq == 0 || i.FirstSeq > bestSeq || (i.FirstSeq == bestSeq && id > bestID) {
				bestID, bestSeq = id, i.FirstSeq
			}
		}
	}
	return bestID, bestID != "", nil
}

// IntentsByLogical returns all intents with logical digest L in request-id
// order.
func (s *Store) IntentsByLogical(logical string) ([]*Intent, error) {
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.repair(); err != nil {
		return nil, err
	}
	all, _ := s.intentsLocked()
	var out []*Intent
	for _, i := range all {
		if i.LogicalDigest == logical {
			out = append(out, i)
		}
	}
	return out, nil
}

func (s *Store) intentsLocked() ([]*Intent, []string) {
	keys := make([]string, 0, len(s.idx.intents))
	for k := range s.idx.intents {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*Intent, 0, len(keys))
	for _, k := range keys {
		out = append(out, cloneIntent(s.idx.intents[k]))
	}
	return out, keys
}

// Sequence returns the committed journal sequence.
func (s *Store) Sequence() (uint64, error) {
	unlock, err := s.lock()
	if err != nil {
		return 0, err
	}
	defer unlock()
	if err := s.repair(); err != nil {
		return 0, err
	}
	return s.seq, nil
}

func (s *Store) rollbackAppend() error {
	s.cleanupErr = s.file.Truncate(s.size)
	if s.cleanupErr == nil {
		s.cleanupErr = fsutil.SyncFile(s.file)
	}
	return s.cleanupErr
}

func privateMode(fi os.FileInfo, want os.FileMode) bool {
	return runtime.GOOS == "windows" || fi.Mode().Perm() == want
}

func realPath(path string) (string, error) {
	prefix := path
	for {
		_, err := os.Lstat(prefix)
		if err == nil {
			break
		}
		if !os.IsNotExist(err) || filepath.Dir(prefix) == prefix {
			return "", err
		}
		prefix = filepath.Dir(prefix)
	}
	real, err := filepath.EvalSymlinks(prefix)
	if err != nil {
		return "", err
	}
	tail, err := filepath.Rel(prefix, path)
	if err != nil {
		return "", err
	}
	return filepath.Join(real, tail), nil
}

func (s *Store) checkCheckpointLocation(allowMissing bool) error {
	if err := checkDirectory(filepath.Dir(s.checkpointPath), allowMissing); err != nil {
		return err
	}
	parent, err := realPath(s.originalParent)
	if err != nil || parent != filepath.Dir(s.checkpointPath) {
		return ErrInvalid
	}
	path, err := realPath(s.checkpointPath)
	if err != nil || path != s.checkpointPath {
		return ErrCheckpoint
	}
	if real, err := realPath(s.dir); err != nil || real != s.dir {
		return ErrInvalid
	}
	if err := rejectAncestor(s.dir, parent); err != nil {
		return err
	}
	if err := rejectAncestor(parent, s.dir); err != nil {
		return err
	}
	info, err := os.Stat(parent)
	if allowMissing && os.IsNotExist(err) && s.checkpointParent == nil {
		return nil
	}
	if err != nil {
		return err
	}
	if s.checkpointParent != nil && !os.SameFile(s.checkpointParent, info) {
		return ErrInvalid
	}
	s.checkpointParent = info
	return nil
}

func (s *Store) syncCheckpointDir() error {
	if err := s.checkCheckpointLocation(false); err != nil {
		return err
	}
	_, err := fsutil.SyncDir(filepath.Dir(s.checkpointPath))
	return err
}

func checkDirectory(path string, allowMissing bool) error {
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		if allowMissing {
			return nil
		}
		return ErrMissing
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() || !privateMode(fi, 0700) {
		return fmt.Errorf("%w: unsafe directory %s", ErrInvalid, path)
	}
	return nil
}

func rejectAncestor(dir, child string) error {
	info, err := os.Stat(dir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for p := child; ; p = filepath.Dir(p) {
		if strings.EqualFold(dir, p) {
			return ErrCheckpoint
		}
		if info != nil {
			fi, err := os.Stat(p)
			if err == nil && os.SameFile(info, fi) {
				return ErrCheckpoint
			}
			if err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		if filepath.Dir(p) == p {
			return nil
		}
	}
}

func (s *Store) readCheckpoint() (checkpoint, error) {
	var cp checkpoint
	if err := s.checkCheckpointLocation(false); err != nil {
		return cp, err
	}
	if err := checkFile(s.checkpointPath); err != nil {
		return cp, errors.Join(ErrCheckpoint, err)
	}
	f, err := os.Open(s.checkpointPath)
	if err != nil {
		return cp, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxCheckpointBytes+1))
	if err != nil {
		return cp, err
	}
	cp, err = verifyCheckpointRaw(raw, s.priv)
	if err != nil {
		return cp, err
	}
	return cp, nil
}

func verifyCheckpointRaw(raw []byte, priv ed25519.PrivateKey) (checkpoint, error) {
	var cp checkpoint
	names := [...]string{"v", "seq", "digest", "key_id", "sig"}
	v, err := jcs.Decode(raw)
	obj, ok := v.(map[string]any)
	if len(raw) > maxCheckpointBytes || err != nil || !ok || len(obj) != len(names) {
		return cp, ErrCheckpoint
	}
	for _, name := range names {
		if obj[name] == nil {
			return cp, ErrCheckpoint
		}
	}
	if json.Unmarshal(raw, &cp) != nil || cp.V != 1 || cp.KeyID != identity.Fingerprint(priv.Public().(ed25519.PublicKey)) ||
		!digestRe.MatchString(cp.Digest) || (cp.Seq == 0 && cp.Digest != GenesisDigest) {
		return cp, ErrCheckpoint
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(cp.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != cp.Sig {
		return cp, ErrCheckpoint
	}
	msg, err := jcs.Marshal(cp.unsignedCheckpoint)
	if err != nil || !ed25519.Verify(priv.Public().(ed25519.PublicKey), msg, sig) {
		return cp, ErrCheckpoint
	}
	return cp, nil
}

func (s *Store) writeCheckpoint(create bool) error {
	u := unsignedCheckpoint{1, s.seq, s.digest(), identity.Fingerprint(s.priv.Public().(ed25519.PublicKey))}
	msg, err := jcs.Marshal(u)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(checkpoint{u, base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, msg))})
	if err != nil {
		return err
	}
	if err := s.checkCheckpointLocation(create); err != nil {
		return err
	}
	write := fsutil.WriteFileAtomic
	if create {
		write = fsutil.CreateFileExclusive
	}
	if _, err = write(s.checkpointPath, raw, 0600); err != nil {
		if visible, e := s.readCheckpoint(); e == nil && visible.unsignedCheckpoint == u {
			s.accepted = u
		}
		return err
	}
	s.accepted = u
	return nil
}

func (s *Store) digest() string { return fmt.Sprintf("sha256:%x", s.prefix.Sum(nil)) }
