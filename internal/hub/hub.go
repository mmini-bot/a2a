// Package hub is the optional store-and-forward mailbox. It stores signed
// envelopes exactly as they were deposited and returns those same bytes.
// It does not decrypt, and it does not import the envelope package: a payload
// is an opaque ciphertext the hub is not allowed to open.
package hub

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/ids"
)

const (
	// MaxEnvelopesPerRecipient is the proposed mailbox cap. A deposit past it
	// is refused; the sender keeps its own outbox copy.
	MaxEnvelopesPerRecipient = 64
	// MaxBytesPerRecipient is the proposed byte cap for one recipient.
	MaxBytesPerRecipient = 8 << 20
	// MaxEnvelopeBytes is the largest envelope the mailbox accepts.
	MaxEnvelopeBytes = 1 << 20
	// MaxRetain is the longest a deposit may be kept. Send already refuses a
	// deadline past seven days; the mailbox applies the same ceiling.
	MaxRetain = 7 * 24 * time.Hour
)

var (
	// ErrBadEnvelope means the bytes are not a sealed envelope the mailbox can
	// route. The ciphertext itself is not inspected.
	ErrBadEnvelope = errors.New("hub: envelope is not a sealed message")
	// ErrTooLarge means the envelope is over MaxEnvelopeBytes.
	ErrTooLarge = errors.New("hub: envelope exceeds 1 MiB")
	// ErrFull means the recipient mailbox is over its count or byte cap.
	ErrFull = errors.New("hub: recipient mailbox is full")
	// ErrWindow means the deadline is already past or further out than MaxRetain.
	ErrWindow = errors.New("hub: envelope deadline is outside the retention window")
	// ErrConflict means a different envelope is already stored under this id.
	ErrConflict = errors.New("hub: a different envelope is already stored for this id")
)

// Meta is the routing header the mailbox reads. Ciphertext is the payload
// ct field, still encoded, never opened.
type Meta struct {
	MsgID      string
	From       string
	To         string
	Deadline   time.Time
	Ciphertext string
}

// Inspect reads the routing header and checks that a ciphertext is present.
// It does not decode the ciphertext and it does not verify the signature.
// Signature checks stay with the recipient, which holds the key.
func Inspect(raw json.RawMessage) (Meta, error) {
	if len(raw) > MaxEnvelopeBytes {
		return Meta{}, ErrTooLarge
	}
	var doc struct {
		MsgID    string `json:"msg_id"`
		From     string `json:"from"`
		To       string `json:"to"`
		Deadline string `json:"deadline"`
		Payload  struct {
			CT string `json:"ct"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return Meta{}, ErrBadEnvelope
	}
	if doc.MsgID == "" || doc.From == "" || doc.To == "" || doc.Payload.CT == "" {
		return Meta{}, ErrBadEnvelope
	}
	if !safeID(doc.MsgID) || !safeID(doc.From) || !safeID(doc.To) {
		return Meta{}, ErrBadEnvelope
	}
	dl, err := ids.Parse(doc.Deadline)
	if err != nil {
		return Meta{}, ErrBadEnvelope
	}
	return Meta{MsgID: doc.MsgID, From: doc.From, To: doc.To, Deadline: dl, Ciphertext: doc.Payload.CT}, nil
}

func safeID(s string) bool {
	if s == "" || len(s) > 80 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// record stores the envelope as base64 so the file encoding cannot compact
// or escape the original bytes. Envelope is filled when the file is read.
type record struct {
	EnvelopeB64 string    `json:"envelope_b64"`
	From        string    `json:"from"`
	To          string    `json:"to"`
	MsgID       string    `json:"msg_id"`
	Deadline    time.Time `json:"deadline"`
	DepositedAt time.Time `json:"deposited_at"`
	Sequence    uint64    `json:"sequence,omitempty"`
	Envelope    []byte    `json:"-"`
	legacyKey   string
}

// Mailbox is one hub's on-disk queue of sealed envelopes.
type Mailbox struct {
	dir        string
	generation string
	journal    *mailboxJournal
	mu         sync.Mutex
	// Each recipient has a separate queue in deposit order. Load it at
	// startup so even the first fetch only touches its owner's records.
	recs     map[string][]record
	loaded   bool
	sequence uint64
}

// Open creates the mailbox directory. The caller passes a private directory
// the daemon owns; this package does not choose a path.
func Open(dir string) (*Mailbox, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// Syncing a deposit inside the mailbox cannot persist the mailbox's
	// own entry in state/. Retry this even if a previous Open created it.
	if _, err := fsutil.SyncDir(filepath.Dir(filepath.Clean(dir))); err != nil {
		return nil, err
	}
	j, err := openMailboxJournal(dir)
	if err != nil {
		return nil, err
	}
	m := &Mailbox{dir: dir, journal: j}
	if err := m.ensure(); err != nil {
		return nil, err
	}
	return m, nil
}

// Close releases the journal file handle, if one is open, so the mailbox
// directory can be removed on platforms that require closed handles.
func (m *Mailbox) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.journal != nil {
		return m.journal.close()
	}
	return nil
}

// Generation returns this mailbox directory's persistent identity, creating
// the identity file lazily on first use. If the mailbox directory is lost or
// replaced, a new identity is created, giving senders evidence that previously
// recorded custody no longer exists.
func (m *Mailbox) Generation() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.generation != "" {
		return m.generation
	}
	gen, err := loadOrCreateGeneration(m.dir)
	if err != nil {
		return ""
	}
	m.generation = gen
	return m.generation
}

func loadOrCreateGeneration(dir string) (string, error) {
	path := filepath.Join(dir, "generation")
	b, err := os.ReadFile(path)
	if err == nil {
		g := strings.TrimSpace(string(b))
		if g == "" || !safeID(g) {
			return "", fmt.Errorf("hub: mailbox generation file is invalid")
		}
		return g, nil
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	g := ids.Random(16)
	if _, err := fsutil.WriteFileAtomic(path, []byte(g+"\n"), 0o600); err != nil {
		return "", err
	}
	return g, nil
}

// Put stores raw exactly. The on-disk key is the sender, recipient and message
// id, so two senders can use the same message id. A second put of the same
// bytes succeeds only after the file is read back and matches, and the
// platform's directory sync completes. Different bytes are ErrConflict.
// A caller reporting custody must use PutWithDurability.
func (m *Mailbox) Put(raw json.RawMessage, now time.Time) error {
	_, err := m.PutWithDurability(raw, now)
	return err
}

// PutWithDurability reports the actual write or duplicate confirmation
// grade. Journal-only means a crash can undo the rename; on such platforms
// the mailbox journal covers this file and is replayed at Open.
func (m *Mailbox) PutWithDurability(raw json.RawMessage, now time.Time) (fsutil.Durability, error) {
	meta, err := Inspect(raw)
	if err != nil {
		return 0, err
	}
	if !meta.Deadline.After(now) || meta.Deadline.Sub(now) > MaxRetain {
		return 0, ErrWindow
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ensure(); err != nil {
		return 0, err
	}
	path := m.file(meta.From, meta.To, meta.MsgID)
	// The index is checked before a new write. A different envelope already
	// remembered for this key is a conflict. The same bytes are success only
	// when the file is read back and still holds those bytes: a missing or
	// different file is not treated as stored.
	if old, ok := m.lookup(meta.From, meta.To, meta.MsgID); ok {
		if !bytes.Equal(old.Envelope, raw) {
			return 0, ErrConflict
		}
		grade, err := m.confirmStored(path, raw)
		if err != nil {
			return 0, err
		}
		if m.journal != nil {
			if err := m.journal.put(old); err != nil {
				return 0, err
			}
		}
		return grade, nil
	}
	prev, rerr := readHubFile(path)
	if rerr != nil && !os.IsNotExist(rerr) {
		return 0, rerr
	}
	if rerr == nil {
		old, ok := decodeRecord(prev)
		if !ok || !bytes.Equal(old.Envelope, raw) {
			return 0, ErrConflict
		}
		// Confirm before indexing. A failed read-back or a failed directory
		// sync must not leave an index entry for a file that was not proven.
		grade, err := m.confirmStored(path, raw)
		if err != nil {
			return 0, err
		}
		if m.journal != nil {
			if err := m.journal.put(old); err != nil {
				return 0, err
			}
		}
		m.remember(old)
		return grade, nil
	}
	queue := m.recs[meta.To]
	bytesUsed := 0
	for _, r := range queue {
		bytesUsed += len(r.Envelope)
	}
	if len(queue) >= MaxEnvelopesPerRecipient || bytesUsed+len(raw) > MaxBytesPerRecipient {
		return 0, ErrFull
	}
	// Keep deposit order even across equal timestamps and clock rollback.
	// The sequence lives in the same atomic write as the envelope.
	r := record{
		EnvelopeB64: base64.StdEncoding.EncodeToString(raw),
		From:        meta.From, To: meta.To, MsgID: meta.MsgID,
		Deadline: meta.Deadline, DepositedAt: now.UTC(),
		Sequence: max(m.sequence+1, uint64(now.UnixNano())),
	}
	body, err := json.Marshal(r)
	if err != nil {
		return 0, err
	}
	grade, err := fsutil.WriteFileAtomic(path, body, 0o600)
	r.Envelope = bytes.Clone(raw)
	r.EnvelopeB64 = ""
	if err == nil && m.journal != nil {
		err = m.journal.put(r)
	}
	if err != nil {
		// A directory sync can fail after rename. Reconcile this one key
		// now, without making the next fetch rebuild the entire index.
		if disk, readErr := os.ReadFile(path); readErr == nil {
			if landed, ok := decodeRecord(disk); ok {
				m.remember(landed)
			}
		} else if !os.IsNotExist(readErr) {
			// Fail closed until a subsequent write or sweep can reload.
			m.loaded = false
		}
		return 0, err
	}
	m.remember(r)
	return grade, nil
}

// MailboxStats is a read-only summary of the stored envelopes.
type MailboxStats struct {
	Recipients int
	Envelopes  int
	Bytes      int
	Oldest     time.Time
}

// Stats returns the current mailbox counts and payload byte total.
func (m *Mailbox) Stats() (MailboxStats, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.loaded {
		return MailboxStats{}, errIndexUnavailable
	}
	var s MailboxStats
	for _, q := range m.recs {
		if len(q) == 0 {
			continue
		}
		s.Recipients++
		s.Envelopes += len(q)
		for _, r := range q {
			s.Bytes += len(r.Envelope)
			if s.Oldest.IsZero() || r.DepositedAt.Before(s.Oldest) {
				s.Oldest = r.DepositedAt
			}
		}
	}
	return s, nil
}

// Ref names one stored envelope. Recipient is not part of Ref: the caller
// passes the authenticated mailbox owner separately, and Ack deletes only a
// record whose To is that owner.
type Ref struct {
	From  string `json:"from"`
	MsgID string `json:"msg_id"`
}

// Ack deletes the envelopes addressed to recipient that match each From and
// message id, then syncs the directory. A message id alone is not enough:
// two senders may deposit the same id for one recipient, and only the named
// sender's copy is removed. Unknown refs are ignored. A ref whose recipient
// is not the mailbox owner is ignored because To is compared with recipient.
func (m *Mailbox) Ack(recipient string, refs []Ref) error {
	if !safeID(recipient) {
		return ErrBadEnvelope
	}
	type key struct{ from, id string }
	want := map[key]bool{}
	for _, ref := range refs {
		if safeID(ref.From) && safeID(ref.MsgID) {
			want[key{ref.From, ref.MsgID}] = true
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.loaded {
		return errIndexUnavailable
	}
	_, err := m.remove(recipient, func(r record) bool {
		return want[key{r.From, r.MsgID}]
	})
	if err != nil {
		return err
	}
	if _, err := fsutil.SyncDir(m.dir); err != nil {
		return err
	}
	return nil
}

// Sweep deletes deposits whose deadline has passed, or whose deposit is older
// than MaxRetain. It returns how many files it removed.
func (m *Mailbox) Sweep(now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ensure(); err != nil {
		return 0, err
	}
	n := 0
	for recipient := range m.recs {
		count, err := m.remove(recipient, func(r record) bool {
			return now.After(r.Deadline) || now.Sub(r.DepositedAt) > MaxRetain
		})
		n += count
		if err != nil {
			return n, err
		}
	}
	if n > 0 {
		if _, err := fsutil.SyncDir(m.dir); err != nil {
			return n, err
		}
	}
	return n, nil
}

// remove keeps the index consistent even if a later unlink fails.
func (m *Mailbox) remove(recipient string, match func(record) bool) (int, error) {
	queue := m.recs[recipient]
	kept := queue[:0]
	var err error
	for _, r := range queue {
		if err == nil && match(r) {
			rerr := os.Remove(m.file(r.From, r.To, r.MsgID))
			if rerr == nil || os.IsNotExist(rerr) {
				if m.journal != nil {
					if jerr := m.journal.del(r); jerr != nil {
						err = jerr
						kept = append(kept, r)
						continue
					}
				}
				continue
			}
			err = rerr
		}
		kept = append(kept, r)
	}
	clear(queue[len(kept):])
	if len(kept) == 0 {
		delete(m.recs, recipient)
	} else {
		m.recs[recipient] = kept
	}
	return len(queue) - len(kept), err
}

func (m *Mailbox) file(from, to, id string) string {
	sum := sha256.Sum256([]byte(from + "\n" + to + "\n" + id))
	return filepath.Join(m.dir, hex.EncodeToString(sum[:])+".json")
}

func (m *Mailbox) ensure() error {
	if m.loaded {
		return nil
	}
	recs, err := m.readDisk()
	if err != nil {
		return err
	}
	m.recs = make(map[string][]record)
	byKey := make(map[string]record, len(recs))
	for _, r := range recs {
		byKey[journalKey(r.From, r.To, r.MsgID)] = r
	}
	if m.journal != nil {
		for key := range m.journal.deleted {
			delete(byKey, key)
		}
		for key, r := range m.journal.recs {
			byKey[key] = r
		}
	}
	for _, r := range byKey {
		m.remember(r)
	}
	m.loaded = true
	return nil
}

// confirmStored re-reads path and requires it to hold raw, then syncs the
// mailbox directory. A missing file, a read error, or different bytes is not
// success.
// readHubFile is os.ReadFile. Tests replace it to fail the second read of
// one deposit, after the first read has already succeeded.
var readHubFile = os.ReadFile

func (m *Mailbox) confirmStored(path string, raw []byte) (fsutil.Durability, error) {
	body, err := readHubFile(path)
	if err != nil {
		return 0, err
	}
	disk, ok := decodeRecord(body)
	if !ok || !bytes.Equal(disk.Envelope, raw) {
		return 0, ErrConflict
	}
	return fsutil.SyncDir(m.dir)
}

func (m *Mailbox) lookup(from, to, id string) (record, bool) {
	for _, old := range m.recs[to] {
		if old.From == from && old.To == to && old.MsgID == id {
			return old, true
		}
	}
	return record{}, false
}

func (m *Mailbox) remember(r record) {
	if _, ok := m.lookup(r.From, r.To, r.MsgID); ok {
		return
	}
	if m.recs == nil {
		m.recs = make(map[string][]record)
	}
	m.sequence = max(m.sequence, r.Sequence)
	if r.Sequence == 0 {
		// Pre-pagination files have no sequence. Preserve their old order
		// (deposit time, then directory order) without rewriting them.
		r.legacyKey = r.DepositedAt.UTC().Format("20060102150405.000000000") + filepath.Base(m.file(r.From, r.To, r.MsgID))
	}
	queue := m.recs[r.To]
	i, _ := slices.BinarySearchFunc(queue, r, compareRecords)
	m.recs[r.To] = slices.Insert(queue, i, r)
}

func (m *Mailbox) readDisk() ([]record, error) {
	ents, err := os.ReadDir(m.dir)
	if err != nil {
		return nil, err
	}
	var recs []record
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || len(name) < 6 || name[len(name)-5:] != ".json" || len(name) > 4 && name[len(name)-4:] == ".tmp" {
			continue
		}
		body, err := os.ReadFile(filepath.Join(m.dir, name))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		r, ok := decodeRecord(body)
		if !ok {
			continue
		}
		recs = append(recs, r)
	}
	return recs, nil
}

func decodeRecord(body []byte) (record, bool) {
	var r record
	if json.Unmarshal(body, &r) != nil || r.MsgID == "" || r.EnvelopeB64 == "" {
		return record{}, false
	}
	raw, err := base64.StdEncoding.DecodeString(r.EnvelopeB64)
	if err != nil || len(raw) > MaxEnvelopeBytes {
		return record{}, false
	}
	r.EnvelopeB64 = ""
	r.Envelope = raw
	return r, true
}

// StoredCiphertext reports the ct field of a stored envelope. Tests use it to
// prove the mailbox did not replace the ciphertext with plaintext.
func StoredCiphertext(raw json.RawMessage) (string, error) {
	meta, err := Inspect(raw)
	if err != nil {
		return "", err
	}
	if meta.Ciphertext == "" {
		return "", fmt.Errorf("hub: missing ciphertext")
	}
	return meta.Ciphertext, nil
}
