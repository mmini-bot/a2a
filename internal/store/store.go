// Package store holds outbox, inbox, dedupe, idempotency and audit (SPEC 5).
//
// Engine: one JSON file per record under dataDir/state, written atomically
// (temporary file, fsync, rename, directory fsync), plus an in-memory index.
// Only the daemon opens it for writing (it holds the single-instance lock);
// offline readers (`a2a audit verify`) use ReadOnly. Every state change also
// appends a line to log/audit.log. Standard library only.
package store

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"a2a/internal/envelope"
	"a2a/internal/fsutil"
	"a2a/internal/ids"
)

// Answer is the receiver's answer to one envelope; the first answer is stored
// and returned again for any redelivery of the same (from, msg_id).
type Answer struct {
	MsgID   string          `json:"msg_id"`
	Status  string          `json:"status"` // accepted | rejected | retry
	Reason  string          `json:"reason,omitempty"`
	Receipt json.RawMessage `json:"receipt,omitempty"`
}

// Answer statuses. AnswerRetry means the receiver could not commit the
// envelope (for example its disk is full) and nothing was recorded; the sender
// must offer the same envelope again later. It is never terminal. A genuine
// rejection is AnswerRejected and is final.
const (
	AnswerAccepted = "accepted"
	AnswerRejected = "rejected"
	AnswerRetry    = "retry"
)

// Transition is one state change, kept on the record.
type Transition struct {
	At    string `json:"at"`
	State string `json:"state"`
	Why   string `json:"why,omitempty"`
}

// OutRecord is one outbox row and the sender's audit row for it.
type OutRecord struct {
	MsgID          string               `json:"msg_id"`
	Peer           string               `json:"peer"`
	Kind           envelope.Kind        `json:"kind"`
	IsReceipt      bool                 `json:"is_receipt,omitempty"`
	ReceiptFor     string               `json:"receipt_for,omitempty"`
	FromAgent      string               `json:"from_agent,omitempty"`
	ToAgent        string               `json:"to_agent,omitempty"`
	CorrelationID  string               `json:"correlation_id,omitempty"`
	IdempotencyKey string               `json:"idempotency_key,omitempty"`
	PayloadHash    string               `json:"payload_hash"`
	BlobHashes     []string             `json:"blob_hashes,omitempty"`
	CreatedAt      string               `json:"created_at"`
	Deadline       time.Time            `json:"deadline"`
	State          envelope.SenderState `json:"state"`
	Attempts       int                  `json:"attempts"`
	RetryCount     int                  `json:"retry_count,omitempty"`  // retry answers received
	NextAttempt    time.Time            `json:"next_attempt,omitempty"` // earliest next offer; zero means now
	FirstAttemptAt string               `json:"first_attempt_at,omitempty"`
	LastAttemptAt  string               `json:"last_attempt_at,omitempty"`
	Path           string               `json:"path,omitempty"` // push | pulled-by-peer
	AcceptedAt     string               `json:"accepted_at,omitempty"`
	ProcessedAt    string               `json:"processed_at,omitempty"`
	Outcome        string               `json:"outcome,omitempty"`
	OutcomeAt      string               `json:"outcome_at,omitempty"`
	OutcomeDetail  string               `json:"outcome_detail,omitempty"`
	Reason         string               `json:"reason,omitempty"`
	Receipts       []json.RawMessage    `json:"receipts,omitempty"` // receiver-signed, verbatim
	ReceiptStages  []string             `json:"receipt_stages,omitempty"`
	History        []Transition         `json:"history"`
	Envelope       json.RawMessage      `json:"envelope"`
}

// InRecord is one inbox row, the dedupe entry and the receiver's audit row.
type InRecord struct {
	From           string                 `json:"from"`
	MsgID          string                 `json:"msg_id"`
	Kind           envelope.Kind          `json:"kind"`
	FromAgent      string                 `json:"from_agent,omitempty"`
	ToAgent        string                 `json:"to_agent,omitempty"`
	CorrelationID  string                 `json:"correlation_id,omitempty"`
	InReplyTo      string                 `json:"in_reply_to,omitempty"`
	IdempotencyKey string                 `json:"idempotency_key,omitempty"`
	CreatedAt      string                 `json:"created_at"`
	Deadline       time.Time              `json:"deadline"`
	State          envelope.ReceiverState `json:"state,omitempty"` // empty when rejected
	Rejected       bool                   `json:"rejected,omitempty"`
	DuplicateOf    string                 `json:"duplicate_of,omitempty"`
	AttemptsSeen   int                    `json:"attempts_seen"`
	FirstSeen      string                 `json:"first_seen"`
	LastSeen       string                 `json:"last_seen"`
	Path           string                 `json:"path"` // pushed-by-peer | pull
	TakenAt        string                 `json:"taken_at,omitempty"`
	Outcome        string                 `json:"outcome,omitempty"`
	OutcomeAt      string                 `json:"outcome_at,omitempty"`
	OutcomeDetail  string                 `json:"outcome_detail,omitempty"`
	ContentType    string                 `json:"content_type,omitempty"`
	Plaintext      []byte                 `json:"plaintext,omitempty"` // D8: plaintext at rest
	PayloadHash    string                 `json:"payload_hash"`
	BlobRefs       []envelope.BlobRef     `json:"blob_refs,omitempty"`
	BlobError      string                 `json:"blob_error,omitempty"`
	BlobVerifiedAt string                 `json:"blob_verified_at,omitempty"`
	Answer         Answer                 `json:"answer"`
	History        []Transition           `json:"history"`
	Envelope       json.RawMessage        `json:"envelope"`
}

// IdemRecord remembers (from, idempotency_key) for 30 days.
//
// A claim is written before the inbox row it belongs to (see
// daemon.acceptInbound). Deadline is the deadline of that row; with it a claim
// whose row never landed (a crash between the two writes) can be told apart
// from a claim whose row was purged long ago: it is an orphan while the row
// could still exist but does not. Claims written before this field existed
// have a zero Deadline and are never treated as orphans.
type IdemRecord struct {
	From     string    `json:"from"`
	Key      string    `json:"key"`
	MsgID    string    `json:"msg_id"`
	At       time.Time `json:"at"`
	Deadline time.Time `json:"deadline,omitempty"`
	Outcome  string    `json:"outcome,omitempty"`
	Detail   string    `json:"detail,omitempty"`
}

// inboxKeep is how long an inbox row outlives its deadline before Purge
// removes it (SPEC 5: the dedupe window).
const inboxKeep = 120*time.Second + 24*time.Hour

// claimOrphanLocked reports whether ir names a row that should still exist
// but does not. Caller holds s.mu.
func (s *Store) claimOrphanLocked(ir *IdemRecord, now time.Time) bool {
	if ir.Deadline.IsZero() || now.After(ir.Deadline.Add(inboxKeep)) {
		return false
	}
	_, has := s.in[ir.From+"/"+ir.MsgID]
	return !has
}

// Store is the per-host state.
type Store struct {
	dir      string
	auditLog string
	readOnly bool
	mu       sync.Mutex
	out      map[string]*OutRecord
	in       map[string]*InRecord // key from/msg_id
	idem     map[string]*IdemRecord
	auditMu  sync.Mutex
}

// ErrNotFound is returned for unknown records.
var ErrNotFound = errors.New("not found")

// Open loads the store from dataDir for the daemon.
func Open(dataDir string) (*Store, error) { return open(dataDir, false) }

// ReadOnly loads the store for offline inspection; writes fail.
func ReadOnly(dataDir string) (*Store, error) { return open(dataDir, true) }

func open(dataDir string, ro bool) (*Store, error) {
	s := &Store{dir: filepath.Join(dataDir, "state"), auditLog: filepath.Join(dataDir, "log", "audit.log"),
		readOnly: ro, out: map[string]*OutRecord{}, in: map[string]*InRecord{}, idem: map[string]*IdemRecord{}}
	if !ro {
		for _, d := range []string{"outbox", "inbox", "idem"} {
			if err := os.MkdirAll(filepath.Join(s.dir, d), 0o700); err != nil {
				return nil, err
			}
		}
		if err := os.MkdirAll(filepath.Dir(s.auditLog), 0o700); err != nil {
			return nil, err
		}
	}
	err := filepath.WalkDir(s.dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".json") {
			return nil
		}
		rel, _ := filepath.Rel(s.dir, p)
		switch strings.SplitN(filepath.ToSlash(rel), "/", 2)[0] {
		case "outbox":
			var r OutRecord
			if err := fsutil.ReadJSON(p, &r); err != nil {
				return err
			}
			s.out[r.MsgID] = &r
		case "inbox":
			var r InRecord
			if err := fsutil.ReadJSON(p, &r); err != nil {
				return err
			}
			s.in[r.From+"/"+r.MsgID] = &r
		case "idem":
			var r IdemRecord
			if err := fsutil.ReadJSON(p, &r); err != nil {
				return err
			}
			s.idem[r.From+"/"+r.Key] = &r
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) outPath(id string) string { return filepath.Join(s.dir, "outbox", safe(id)+".json") }
func (s *Store) inPath(from, id string) string {
	return filepath.Join(s.dir, "inbox", safe(from), safe(id)+".json")
}
func (s *Store) idemPath(from, key string) string {
	h := sha256.Sum256([]byte(key))
	return filepath.Join(s.dir, "idem", safe(from), hex.EncodeToString(h[:])+".json")
}

// safe keeps ids usable as file names.
func safe(id string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '_'
	}, id)
}

func (s *Store) write(path string, v any) error {
	if s.readOnly {
		return errors.New("store opened read-only")
	}
	return fsutil.WriteJSONAtomic(path, v, 0o600)
}

func cloneOut(r *OutRecord) *OutRecord {
	c := *r
	c.Receipts = append([]json.RawMessage(nil), r.Receipts...)
	c.History = append([]Transition(nil), r.History...)
	return &c
}

func cloneIn(r *InRecord) *InRecord {
	c := *r
	c.History = append([]Transition(nil), r.History...)
	c.BlobRefs = append([]envelope.BlobRef(nil), r.BlobRefs...)
	return &c
}

// SetState records a transition on a record's history.
func (r *OutRecord) SetState(st envelope.SenderState, why string) {
	if r.State == st {
		return
	}
	r.State = st
	r.History = append(r.History, Transition{At: ids.Now(), State: string(st), Why: why})
}

// SetState records a transition on a record's history.
func (r *InRecord) SetState(st envelope.ReceiverState, why string) {
	if r.State == st {
		return
	}
	r.State = st
	r.History = append(r.History, Transition{At: ids.Now(), State: string(st), Why: why})
}

// PutOut commits a new outbox row (with its audit line).
func (s *Store) PutOut(r *OutRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.out[r.MsgID]; ok {
		return errors.New("duplicate msg_id")
	}
	if err := s.write(s.outPath(r.MsgID), r); err != nil {
		return err
	}
	s.out[r.MsgID] = cloneOut(r)
	s.Audit(map[string]any{"side": "sender", "event": "enqueue", "msg_id": r.MsgID, "peer": r.Peer, "kind": r.Kind, "state": r.State})
	return nil
}

// GetOut returns a copy of an outbox row.
func (s *Store) GetOut(id string) (*OutRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.out[id]
	if !ok {
		return nil, false
	}
	return cloneOut(r), true
}

// UpdateOut applies fn to an outbox row and persists it if fn returns nil.
func (s *Store) UpdateOut(id string, fn func(r *OutRecord) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.out[id]
	if !ok {
		return ErrNotFound
	}
	c := cloneOut(cur)
	before := c.State
	if err := fn(c); err != nil {
		return err
	}
	if err := s.write(s.outPath(id), c); err != nil {
		return err
	}
	s.out[id] = c
	if c.State != before {
		s.Audit(map[string]any{"side": "sender", "event": "state", "msg_id": id, "peer": c.Peer,
			"from_state": before, "state": c.State, "attempts": c.Attempts})
	}
	return nil
}

// ListOut returns copies of outbox rows matching keep, oldest first.
func (s *Store) ListOut(keep func(r *OutRecord) bool) []*OutRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	var res []*OutRecord
	for _, r := range s.out {
		if keep == nil || keep(r) {
			res = append(res, cloneOut(r))
		}
	}
	sort.Slice(res, func(i, j int) bool { return res[i].MsgID < res[j].MsgID })
	return res
}

// WithInbox runs fn under the store lock with direct access to the inbox
// lookup and commit functions, so a dedupe check and its commit are atomic.
func (s *Store) WithInbox(fn func(tx *InboxTx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fn(&InboxTx{s: s})
}

// InboxTx is the locked view used by WithInbox.
type InboxTx struct{ s *Store }

// Get returns a copy of an inbox row.
func (tx *InboxTx) Get(from, id string) (*InRecord, bool) {
	r, ok := tx.s.in[from+"/"+id]
	if !ok {
		return nil, false
	}
	return cloneIn(r), true
}

// Put commits an inbox row.
func (tx *InboxTx) Put(r *InRecord) error {
	if err := tx.s.write(tx.s.inPath(r.From, r.MsgID), r); err != nil {
		return err
	}
	tx.s.in[r.From+"/"+r.MsgID] = cloneIn(r)
	return nil
}

// Idem returns the idempotency record for (from, key).
func (tx *InboxTx) Idem(from, key string) (*IdemRecord, bool) {
	r, ok := tx.s.idem[from+"/"+key]
	if !ok {
		return nil, false
	}
	c := *r
	return &c, true
}

// PutIdem commits an idempotency record.
func (tx *InboxTx) PutIdem(r *IdemRecord) error {
	if err := tx.s.write(tx.s.idemPath(r.From, r.Key), r); err != nil {
		return err
	}
	c := *r
	tx.s.idem[r.From+"/"+r.Key] = &c
	return nil
}

// Has reports whether an inbox row exists.
func (tx *InboxTx) Has(from, id string) bool {
	_, ok := tx.s.in[from+"/"+id]
	return ok
}

// IdemOrphan reports whether a claim names an inbox row that never landed
// (see IdemRecord). Such a claim must not suppress anything.
func (tx *InboxTx) IdemOrphan(ir *IdemRecord, now time.Time) bool {
	return tx.s.claimOrphanLocked(ir, now)
}

// DeleteIdem removes a claim, on disk first, then in memory. It is how a
// failed commit takes its own claim back.
func (tx *InboxTx) DeleteIdem(from, key string) error {
	if tx.s.readOnly {
		return errors.New("store opened read-only")
	}
	if err := os.Remove(tx.s.idemPath(from, key)); err != nil && !os.IsNotExist(err) {
		return err
	}
	delete(tx.s.idem, from+"/"+key)
	return nil
}

// RepairClaims removes orphan claims (a claim whose inbox row never landed,
// left by a crash between the two writes of one commit) and returns how many.
// It looks only at the in-memory index, so it is cheap enough for start-up.
func (s *Store) RepairClaims(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := 0
	for k, r := range s.idem {
		if s.claimOrphanLocked(r, now) {
			if err := os.Remove(s.idemPath(r.From, r.Key)); err != nil && !os.IsNotExist(err) {
				continue // still an orphan; the use-time rule keeps it harmless
			}
			delete(s.idem, k)
			removed++
		}
	}
	return removed
}

// FindIn returns the inbox row with msg_id id from any sender.
func (s *Store) FindIn(id string) (*InRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.in {
		if r.MsgID == id {
			return cloneIn(r), true
		}
	}
	return nil, false
}

// UpdateIn applies fn to an inbox row and persists it.
func (s *Store) UpdateIn(from, id string, fn func(r *InRecord) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.in[from+"/"+id]
	if !ok {
		return ErrNotFound
	}
	c := cloneIn(cur)
	before := c.State
	if err := fn(c); err != nil {
		return err
	}
	if err := s.write(s.inPath(from, id), c); err != nil {
		return err
	}
	s.in[from+"/"+id] = c
	if c.State != before {
		s.Audit(map[string]any{"side": "receiver", "event": "state", "msg_id": id, "peer": from,
			"from_state": before, "state": c.State})
	}
	return nil
}

// ListIn returns copies of inbox rows matching keep, oldest first.
func (s *Store) ListIn(keep func(r *InRecord) bool) []*InRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	var res []*InRecord
	for _, r := range s.in {
		if keep == nil || keep(r) {
			res = append(res, cloneIn(r))
		}
	}
	sort.Slice(res, func(i, j int) bool { return res[i].MsgID < res[j].MsgID })
	return res
}

// Purge removes inbox rows whose dedupe window ended and idempotency records
// older than 30 days (SPEC 5).
func (s *Store) Purge(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, r := range s.in {
		if now.After(r.Deadline.Add(inboxKeep)) {
			os.Remove(s.inPath(r.From, r.MsgID))
			delete(s.in, k)
		}
	}
	for k, r := range s.idem {
		if now.Sub(r.At) > 30*24*time.Hour {
			os.Remove(s.idemPath(r.From, r.Key))
			delete(s.idem, k)
		}
	}
}

// Audit appends one JSON line to log/audit.log.
func (s *Store) Audit(ev map[string]any) {
	if s.readOnly {
		return
	}
	ev["ts"] = ids.Now()
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	f, err := os.OpenFile(s.auditLog, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	f.Write(append(b, '\n'))
}

// AuditLines returns audit.log lines mentioning msgID.
func AuditLines(dataDir, msgID string) ([]json.RawMessage, error) {
	f, err := os.Open(filepath.Join(dataDir, "log", "audit.log"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var res []json.RawMessage
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		if strings.Contains(sc.Text(), msgID) {
			res = append(res, json.RawMessage(append([]byte(nil), sc.Bytes()...)))
		}
	}
	return res, sc.Err()
}
