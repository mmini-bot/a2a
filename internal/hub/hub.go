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
	Envelope    []byte    `json:"-"`
}

// Mailbox is one hub's on-disk queue of sealed envelopes.
type Mailbox struct {
	dir string
	mu  sync.Mutex
	// recs is the in-memory index, loaded once from disk. Later calls do not
	// re-read every recipient's files.
	recs   []record
	loaded bool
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
	return &Mailbox{dir: dir}, nil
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
// grade. Journal-only means a crash can undo the rename. The mailbox has
// no separate journal covering this file.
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
		return m.confirmStored(path, raw)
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
		m.remember(old)
		return grade, nil
	}
	n, bytesUsed := 0, 0
	for _, r := range m.recs {
		if r.To != meta.To {
			continue
		}
		n++
		bytesUsed += len(r.Envelope)
	}
	if n >= MaxEnvelopesPerRecipient || bytesUsed+len(raw) > MaxBytesPerRecipient {
		return 0, ErrFull
	}
	body, err := json.Marshal(record{
		EnvelopeB64: base64.StdEncoding.EncodeToString(raw),
		From:        meta.From, To: meta.To, MsgID: meta.MsgID,
		Deadline: meta.Deadline, DepositedAt: now.UTC(),
	})
	if err != nil {
		return 0, err
	}
	// WriteFileAtomic already syncs the directory. An error after the rename
	// leaves the new file in place, so the index is dropped and the next call
	// reads the directory again instead of missing that file.
	grade, err := fsutil.WriteFileAtomic(path, body, 0o600)
	if err != nil {
		m.dropIndex()
		return 0, err
	}
	m.remember(record{
		Envelope: append([]byte(nil), raw...), From: meta.From, To: meta.To, MsgID: meta.MsgID,
		Deadline: meta.Deadline, DepositedAt: now.UTC(),
	})
	return grade, nil
}

// List returns unexpired envelope bytes for recipient, oldest deposit first.
// The bytes are the deposit, not a re-encoding. now drops a deadline that has
// already passed even if sweep has not run.
func (m *Mailbox) List(recipient string, now time.Time) ([]json.RawMessage, error) {
	if !safeID(recipient) {
		return nil, ErrBadEnvelope
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ensure(); err != nil {
		return nil, err
	}
	var out []json.RawMessage
	for _, r := range m.recs {
		if r.To != recipient || !now.Before(r.Deadline) {
			continue
		}
		out = append(out, append(json.RawMessage(nil), r.Envelope...))
	}
	return out, nil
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
	if err := m.ensure(); err != nil {
		return err
	}
	kept := m.recs[:0]
	for _, r := range m.recs {
		if r.To == recipient && want[key{r.From, r.MsgID}] {
			if err := os.Remove(m.file(r.From, r.To, r.MsgID)); err != nil && !os.IsNotExist(err) {
				// The in-place filter already rewrote the index. Drop it so
				// the next call reloads from disk.
				m.dropIndex()
				return err
			}
			continue
		}
		kept = append(kept, r)
	}
	m.recs = clearTail(kept)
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
	kept := m.recs[:0]
	for _, r := range m.recs {
		if now.After(r.Deadline) || now.Sub(r.DepositedAt) > MaxRetain {
			if err := os.Remove(m.file(r.From, r.To, r.MsgID)); err != nil && !os.IsNotExist(err) {
				m.dropIndex()
				return n, err
			}
			n++
			continue
		}
		kept = append(kept, r)
	}
	m.recs = clearTail(kept)
	if n > 0 {
		if _, err := fsutil.SyncDir(m.dir); err != nil {
			return n, err
		}
	}
	return n, nil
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
	m.recs = recs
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
	for _, old := range m.recs {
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
	m.recs = append(m.recs, r)
	sortByDeposit(m.recs)
}

func (m *Mailbox) dropIndex() {
	for i := range m.recs {
		m.recs[i] = record{}
	}
	m.recs = nil
	m.loaded = false
}

// clearTail drops envelope bytes left in the backing array after an in-place
// filter. The shortened slice would otherwise keep removed records alive.
func clearTail(s []record) []record {
	tail := s[len(s):cap(s)]
	for i := range tail {
		tail[i] = record{}
	}
	return s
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
	// Oldest deposit first so a fetch drains in arrival order. Equal times
	// keep directory order, which is what ReadDir returned.
	sortByDeposit(recs)
	return recs, nil
}

func decodeRecord(body []byte) (record, bool) {
	var r record
	if json.Unmarshal(body, &r) != nil || r.MsgID == "" || r.EnvelopeB64 == "" {
		return record{}, false
	}
	raw, err := base64.StdEncoding.DecodeString(r.EnvelopeB64)
	if err != nil {
		return record{}, false
	}
	r.Envelope = raw
	return r, true
}

func sortByDeposit(recs []record) {
	for i := 1; i < len(recs); i++ {
		j := i
		for j > 0 && recs[j].DepositedAt.Before(recs[j-1].DepositedAt) {
			recs[j], recs[j-1] = recs[j-1], recs[j]
			j--
		}
	}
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
