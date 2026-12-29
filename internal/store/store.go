// Package store holds outbox, inbox, dedupe, idempotency and audit (SPEC 5).
//
// Engine: one JSON file per record under dataDir/state, written atomically
// (temporary file, fsync, rename, directory fsync), plus an in-memory index.
// Only the daemon opens it for writing (it holds the single-instance lock);
// offline readers (`a2a audit verify`) use ReadOnly. Every state change also
// appends a line to log/audit.log. Standard library only.
package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/ids"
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
	// AnswerUndeliverable: the receiver cannot open the envelope at all - the
	// key its payload names is gone - so it hands the message back. Final for
	// the sender, which records FAILED_UNDELIVERED rather than retrying a
	// ciphertext that no key will ever open.
	AnswerUndeliverable = "undeliverable"
)

// Transition is one state change, kept on the record.
type Transition struct {
	At    string `json:"at"`
	State string `json:"state"`
	Why   string `json:"why,omitempty"`
}

// ProtectedBinding retains the authorization context needed after restart.
// The credential, proof and application data remain inside the ciphertext.
type ProtectedBinding struct {
	Domain           string    `json:"domain"`
	RuleID           string    `json:"rule_id"`
	Issuer           string    `json:"issuer"`
	SubjectAgent     string    `json:"subject_agent"`
	Operation        string    `json:"operation"`
	MessageKind      string    `json:"message_kind"`
	RosterDigest     string    `json:"roster_digest"`
	PolicySeq        uint64    `json:"policy_seq"`
	PolicyDigest     string    `json:"policy_digest"`
	EnvelopeDigest   string    `json:"envelope_digest"`
	ActionDigest     string    `json:"action_digest"`
	CredentialDigest string    `json:"credential_digest"`
	CredentialID     string    `json:"credential_id"`
	ProofID          string    `json:"proof_id"`
	CredentialExpiry time.Time `json:"credential_expiry"`
	// CredentialRaw is the verbatim issuer-signed credential needed by an
	// admission attestation request after a restart.
	CredentialRaw json.RawMessage `json:"credential,omitempty"`
}

// OutRecord is one outbox row and the sender's audit row for it.
type OutRecord struct {
	MsgID          string        `json:"msg_id"`
	Peer           string        `json:"peer"`
	Kind           envelope.Kind `json:"kind"`
	IsReceipt      bool          `json:"is_receipt,omitempty"`
	ReceiptFor     string        `json:"receipt_for,omitempty"`
	FromAgent      string        `json:"from_agent,omitempty"`
	ToAgent        string        `json:"to_agent,omitempty"`
	CorrelationID  string        `json:"correlation_id,omitempty"`
	IdempotencyKey string        `json:"idempotency_key,omitempty"`
	PayloadHash    string        `json:"payload_hash"`
	BlobHashes     []string      `json:"blob_hashes,omitempty"`
	// ContentType is the payload's media type as it left this node, taken from
	// the signed envelope after classification and reply inheritance (ARCH-341
	// D2, design 3.6.1). It is the class on the wire, not the caller's input: a
	// reply the classifier promoted to L3 must read as L3 here, or the D2 veto
	// would be reading a claim the envelope contradicts.
	ContentType string `json:"content_type"`
	// ContentTypeKnown is true only when this build wrote the class. A row
	// written before the class existed decodes with false, and false is not a
	// class: D2 parks such a parent `receipt_l3_parent` rather than assuming it
	// is ordinary text.
	ContentTypeKnown bool                 `json:"content_type_known"`
	CreatedAt        string               `json:"created_at"`
	Deadline         time.Time            `json:"deadline"`
	State            envelope.SenderState `json:"state"`
	Attempts         int                  `json:"attempts"`
	RetryCount       int                  `json:"retry_count,omitempty"`  // retry answers received
	NextAttempt      time.Time            `json:"next_attempt,omitempty"` // earliest next offer; zero means now
	FirstAttemptAt   string               `json:"first_attempt_at,omitempty"`
	LastAttemptAt    string               `json:"last_attempt_at,omitempty"`
	Path             string               `json:"path,omitempty"` // push | pulled-by-peer
	AcceptedAt       string               `json:"accepted_at,omitempty"`
	ProcessedAt      string               `json:"processed_at,omitempty"`
	Outcome          string               `json:"outcome,omitempty"`
	OutcomeAt        string               `json:"outcome_at,omitempty"`
	OutcomeDetail    string               `json:"outcome_detail,omitempty"`
	Reason           string               `json:"reason,omitempty"`
	// RequirePath keeps a send that requested direct delivery off the relay.
	RequirePath bool `json:"require_path,omitempty"`
	// HubDeposited is when this sealed envelope was deposited at the optional
	// hub. Zero means it has not been, which is every message while relay is off.
	// HubNext is the earliest time a failed deposit may be tried again, so one
	// recipient's full mailbox does not occupy every deposit slot.
	HubDeposited time.Time `json:"hub_deposited,omitempty"`
	HubNext      time.Time `json:"hub_next,omitempty"`
	// HubGeneration is the hub mailbox generation that confirmed custody.
	HubGeneration string            `json:"hub_generation,omitempty"`
	Receipts      []json.RawMessage `json:"receipts,omitempty"` // receiver-signed, verbatim
	ReceiptStages []string          `json:"receipt_stages,omitempty"`
	// Evidence holds additional distinct verified receipts (up to eight) on
	// a final protected row. It never changes State, Reason, AcceptedAt or
	// Receipts, the original delivery result.
	Evidence  []json.RawMessage `json:"evidence,omitempty"`
	History   []Transition      `json:"history"`
	Envelope  json.RawMessage   `json:"envelope"`
	Protected *ProtectedBinding `json:"protected,omitempty"`
}

// Claim is the idempotency claim of one accepted message. It is stored inside
// the inbox row it belongs to (InRecord.Claim), so the row and its claim are
// one atomic write: a task whose row is on disk has its claim on disk, with no
// window between them for a crash to land in. It is also the form a claim
// takes when it outlives its row (see Store.Purge and IdemRecord.Retained).
type Claim struct {
	Key      string    `json:"key"`
	At       time.Time `json:"at"`
	Deadline time.Time `json:"deadline,omitempty"`
	Outcome  string    `json:"outcome,omitempty"`
	Detail   string    `json:"detail,omitempty"`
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
	Claim          *Claim                 `json:"claim,omitempty"` // committed with the row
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
	TakenBy        string                 `json:"taken_by,omitempty"`
	TakenClaim     string                 `json:"taken_claim,omitempty"`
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
	// PendingReceipt is a signed receipt this node owes the sender, committed
	// in the same write as the state change that made it due. The outbox row
	// is derived from it (Node.flushReceipts) and the field is cleared once
	// that row exists; a crash in between costs nothing, because the receipt
	// bytes are on disk and the promotion is idempotent by message ID.
	PendingReceipt json.RawMessage `json:"pending_receipt,omitempty"`
	// Completion can precede promotion of the processed receipt. Keep its
	// outcome independently. Older rows can hold either in PendingReceipt.
	PendingOutcome json.RawMessage `json:"pending_outcome,omitempty"`
	History        []Transition    `json:"history"`
	Envelope       json.RawMessage `json:"envelope"`
}

// IdemRecord is the lookup form of an idempotency claim, remembered for 30
// days. Since an accepted message carries its claim inside its own row
// (InRecord.Claim), the claim is not a second file: the index below is built
// from committed rows at start-up, so a runnable task can never exist without
// the claim that names it.
//
// A claim outlives its row. When Purge removes an inbox row it first writes
// the claim here as a standalone record with Retained set, so the 30-day
// idempotency window is not shortened to the inbox retention window. Records
// written by an older version (claim file plus row file) still load and are
// treated as before: a claim whose row never landed is an orphan and must not
// suppress anything, which the Deadline field makes detectable.
type IdemRecord struct {
	From     string    `json:"from"`
	Key      string    `json:"key"`
	MsgID    string    `json:"msg_id"`
	At       time.Time `json:"at"`
	Deadline time.Time `json:"deadline,omitempty"`
	Outcome  string    `json:"outcome,omitempty"`
	Detail   string    `json:"detail,omitempty"`
	// Retained marks a claim that outlived its row on purpose. It is never an
	// orphan: its row was removed because the dedupe window ended, not because
	// a commit failed.
	Retained bool `json:"retained,omitempty"`
}

// DedupWindow is how long an idempotency record lives (SPEC 5). It is also the
// retention a retired encryption key gets (internal/enckeys): a queued message
// is inside the dedup window by construction, so keeping a key for that long
// covers every ciphertext this node can still be offered as new.
const DedupWindow = 30 * 24 * time.Hour

// inboxKeep is how long an inbox row outlives its deadline before Purge
// removes it (SPEC 5: the dedupe window).
const inboxKeep = 120*time.Second + 24*time.Hour

// OutboxRetention is how long a final outbox row (including its receipts) is
// kept after its final transition. Stage 3 retention decision (Mark,
// 2026-12-20): purge after 7 days while the audit log keeps the event lines.
const OutboxRetention = 7 * 24 * time.Hour

// PurgeResult reports what one Purge pass removed. Counts are best effort for
// operator visibility; the state files remain the source of truth.
type PurgeResult struct {
	Inbox  int
	Outbox int
	Idem   int
}

// claimOrphanLocked reports whether ir names a row that should still exist
// but does not. Caller holds s.mu.
func (s *Store) claimOrphanLocked(ir *IdemRecord, now time.Time) bool {
	if ir.Retained {
		return false // moved out of its row at purge time; it outlives the row on purpose
	}
	if ir.Deadline.IsZero() || now.After(ir.Deadline.Add(inboxKeep)) {
		return false
	}
	if _, has := s.in[ir.From+"/"+ir.MsgID]; has {
		return false
	}
	// The row's file may be in place even though memory does not hold it: a
	// write whose rename landed and whose directory sync then failed reports
	// an error but leaves a row a restart would load. Its claim is therefore
	// not orphaned.
	if _, err := os.Stat(s.inPath(ir.From, ir.MsgID)); err == nil {
		return false
	}
	return true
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
	problems []string // state files the store could not use, reported at start-up

	// jr is the per-peer append-only journal (Windows only, SPEC 5). It is
	// the authority for the acceptance record, its idempotency claim and the
	// receipt this node owes; the JSON row is a rebuildable view.
	jr             *journal
	journaled      map[string]bool // keys the journal replayed
	warnings       []string        // journal problems, logged at start-up
	outboxTerminal func(*OutRecord)
	// outboxPurgeGate, when set, adds the Stage 4.1 protected-row purge rule.
	// It is called with the store lock held and must not call Store methods.
	outboxPurgeGate func(*OutRecord, time.Time) bool
}

// ErrNotFound is returned for unknown records.
var ErrNotFound = errors.New("not found")

// ErrDuplicate means a record with that identity is already stored. Committing
// the same derived record twice (a receipt promoted again after a restart) is
// therefore harmless.
var ErrDuplicate = errors.New("duplicate msg_id")

// Open loads the store from dataDir for the daemon, with the journal when the
// platform needs one (Windows).
func Open(dataDir string) (*Store, error) { return open(dataDir, false) }

// ReadOnly loads the store for offline inspection; writes fail.
func ReadOnly(dataDir string) (*Store, error) { return open(dataDir, true) }

// OpenJournaled loads the store with the per-peer journal switched on whatever
// the platform. It is what Open does on Windows; a test on another platform
// opens a store this way to exercise the same code path.
func OpenJournaled(dataDir string) (*Store, error) { return openWith(dataDir, false, true) }

func open(dataDir string, ro bool) (*Store, error) { return openWith(dataDir, ro, journalOn()) }

func openWith(dataDir string, ro, journaled bool) (*Store, error) {
	s := &Store{dir: filepath.Join(dataDir, "state"), auditLog: filepath.Join(dataDir, "log", "audit.log"),
		readOnly: ro, out: map[string]*OutRecord{}, in: map[string]*InRecord{}, idem: map[string]*IdemRecord{},
		journaled: map[string]bool{}}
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
				s.problems = append(s.problems, fmt.Sprintf("%s: %v", rel, err))
				return nil
			}
			if r.MsgID == "" {
				s.problems = append(s.problems, fmt.Sprintf("%s: no msg_id", rel))
				return nil
			}
			s.out[r.MsgID] = &r
		case "inbox":
			var r InRecord
			if err := fsutil.ReadJSON(p, &r); err != nil {
				s.problems = append(s.problems, fmt.Sprintf("%s: %v", rel, err))
				return nil
			}
			if r.From == "" || r.MsgID == "" {
				s.problems = append(s.problems, fmt.Sprintf("%s: no from or msg_id", rel))
				return nil
			}
			s.in[r.From+"/"+r.MsgID] = &r
		case "idem":
			var r IdemRecord
			if err := fsutil.ReadJSON(p, &r); err != nil {
				s.problems = append(s.problems, fmt.Sprintf("%s: %v", rel, err))
				return nil
			}
			if r.From == "" || r.Key == "" {
				s.problems = append(s.problems, fmt.Sprintf("%s: no from or key", rel))
				return nil
			}
			s.idem[r.From+"/"+r.Key] = &r
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// A state file the store could not read is a fault to report, not a reason
	// to refuse to start: the file is left on disk (it may hold the only copy
	// of a message) and every record it held is invisible to this run, which
	// is exactly what the audit's enqueue cross-check is for.
	for _, pr := range s.problems {
		_ = s.Audit(map[string]any{"side": "store", "event": "state_unreadable", "file": pr})
	}
	// Bring a store written by an older build up to StoreVersion before any
	// row is handed out, so a class is either present or explicitly unknown.
	if !ro {
		if err := s.migrate(); err != nil {
			return nil, err
		}
	}
	// The journal is the authority for the records it was written for: replay
	// it over the rows on disk before the claim index is built, so an
	// acceptance whose row file never landed is still there, with its claim
	// and its answer.
	if journaled {
		if ro {
			// A reader (doctor, audit) walks the journal but never creates
			// it: opening a store for inspection must not change what it
			// inspects.
			s.jr = &journal{dir: filepath.Join(s.dir, "journal"), files: map[string]*os.File{}}
		} else {
			j, err := newJournal(filepath.Join(s.dir, "journal"))
			if err != nil {
				return nil, err
			}
			s.jr = j
		}
		if err := s.loadJournal(); err != nil {
			return nil, err
		}
		s.reportRowsOutsideTheJournal()
	}
	// The claim index is rebuilt from committed state: every loaded row that
	// carries a claim is the authority for it. A claim also has a file of its
	// own only when it outlived its row (Retained) or was written by an older
	// version, so a row always wins over a file for the same key.
	for _, r := range s.in {
		s.indexClaimLocked(r)
	}
	return s, nil
}

// StoreVersion is the on-disk shape of this package's records. It is bumped
// when a field is added that must be present in a row written by this build, so
// an older row can be told apart from a new one.
const StoreVersion = 2

// storeMeta is the migration marker kept at state/schema.json.
type storeMeta struct {
	Version int `json:"version"`
}

// migrate brings a store written by an older build up to StoreVersion. It is
// additive and idempotent, and it is the whole of the store's migration for the
// outbox wire class (ARCH-341 D2, design 3.6.1): version 1 rows predate
// OutRecord.ContentType and OutRecord.ContentTypeKnown, so those two keys are
// absent from their JSON.
//
// The point of rewriting them is that "no such field" and "known false" must not
// be the same reading. After this pass every outbox row carries both keys, so a
// row without a class is a row this build wrote and cannot explain, not merely a
// row from before the field existed.
func (s *Store) migrate() error {
	metaPath := filepath.Join(s.dir, "schema.json")
	meta := storeMeta{}
	if raw, err := os.ReadFile(metaPath); err == nil {
		_ = json.Unmarshal(raw, &meta)
	}
	if meta.Version >= StoreVersion {
		return nil
	}
	for id, r := range s.out {
		if r.ContentTypeKnown {
			continue
		}
		path := s.outPath(id)
		raw, err := os.ReadFile(path)
		if err != nil {
			continue // unreadable is already a reported problem; keep the file
		}
		var probe map[string]json.RawMessage
		if json.Unmarshal(raw, &probe) != nil {
			continue
		}
		if _, ok := probe["content_type_known"]; ok {
			continue
		}
		if err := s.write(path, r); err != nil && !errors.Is(err, ErrNotDurable) {
			return fmt.Errorf("migrate %s: %w", id, err)
		}
	}
	meta.Version = StoreVersion
	return s.write(metaPath, meta)
}

// Problems returns the state files this run could not read, one line each. The
// daemon logs them at start-up; the files are kept.
func (s *Store) Problems() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.problems...)
}

// indexClaimLocked points the claim index at r's claim, when it has one.
// Caller holds s.mu.
func (s *Store) indexClaimLocked(r *InRecord) {
	if r.Claim == nil || r.Claim.Key == "" {
		return
	}
	key := r.From + "/" + r.Claim.Key
	// A row can become unreadable after its claim was indexed. Do not let
	// that index entry survive the row or displace a newer valid owner.
	if !envelope.OrdinaryStored(r.Envelope, r.Kind) {
		if prev := s.idem[key]; prev != nil && prev.MsgID == r.MsgID {
			delete(s.idem, key)
		}
		return
	}
	s.idem[key] = &IdemRecord{From: r.From, Key: r.Claim.Key, MsgID: r.MsgID,
		At: r.Claim.At, Deadline: r.Claim.Deadline, Outcome: r.Claim.Outcome, Detail: r.Claim.Detail}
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

// ErrNotDurable means written, not proven durable: the record's file is in
// place and a restart will load it, but the write reported an error after the
// rename (a directory sync failed), so a crash now may lose it. PutOut and
// UpdateOut return it wrapped with the cause, having updated memory as on
// success.
var ErrNotDurable = errors.New("written, not proven durable")

func (s *Store) write(path string, v any) error {
	return s.writeMode(path, v, false)
}

// writeMode writes v and, when requireFull is set, refuses a durability verdict
// weaker than DurabilityFull (a platform without directory sync cannot prove a
// protected row or its receipt-derived state).
func (s *Store) writeMode(path string, v any, requireFull bool) error {
	if s.readOnly {
		return errors.New("store opened read-only")
	}
	b, err := encodeRecord(v)
	if err != nil {
		return err
	}
	d, err := fsutil.WriteFileAtomic(path, b, 0o600)
	if err != nil {
		return err
	}
	if requireFull && d != fsutil.DurabilityFull {
		return fmt.Errorf("%w: directory durability unavailable", ErrNotDurable)
	}
	return nil
}

// SyncOut rewrites the complete current row for id and syncs it, proving the
// in-memory record durable. It is the retry used after ErrNotDurable.
func (s *Store) SyncOut(id string) error {
	if s.readOnly {
		return ErrNotDurable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.out[id]
	if !ok {
		return ErrNotFound
	}
	return s.writeMode(s.outPath(id), r, true)
}

// ConfirmOutboxDurable re-syncs the outbox directory and its parent and
// re-verifies every loaded row's canonical bytes. Recovery calls it before
// consuming anything receipt-derived: a visible row is not proof of durability.
func (s *Store) ConfirmOutboxDurable() error {
	if s.readOnly {
		return errors.New("store opened read-only")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if d, err := fsutil.SyncDir(filepath.Join(s.dir, "outbox")); err != nil {
		return err
	} else if d != fsutil.DurabilityFull {
		return fmt.Errorf("outbox directory durability unavailable: %v", d)
	}
	if d, err := fsutil.SyncDir(s.dir); err != nil {
		return err
	} else if d != fsutil.DurabilityFull {
		return fmt.Errorf("outbox parent directory durability unavailable: %v", d)
	}
	for id, r := range s.out {
		want, err := encodeRecord(r)
		if err != nil {
			return err
		}
		got, err := os.ReadFile(s.outPath(id))
		if err != nil {
			return err
		}
		if !bytes.Equal(got, want) {
			// Rows written before the hub fields existed omit them; rows
			// written by builds whose wire struct serialized zero hub times
			// include them explicitly. Accept exactly those two encodings of
			// the in-memory row and nothing else.
			legacy, lerr := encodeOutRecordZeroHub(r)
			if lerr != nil || !bytes.Equal(got, legacy) {
				return fmt.Errorf("outbox row %s does not match its durable bytes", id)
			}
		}
	}
	return nil
}

// SetOutboxPurgeGate installs the protected-row purge predicate. nil keeps the
// historical store-only floors.
func (s *Store) SetOutboxPurgeGate(fn func(*OutRecord, time.Time) bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.outboxPurgeGate = fn
	s.mu.Unlock()
}

// sameJSON reports whether a and b are the same JSON text aside from
// insignificant whitespace. Number literals, duplicate keys, and member
// order stay exact. Invalid JSON is not the same as anything.
func sameJSON(a, b []byte) bool {
	var ab, bb bytes.Buffer
	if json.Compact(&ab, a) != nil || json.Compact(&bb, b) != nil {
		return false
	}
	return bytes.Equal(ab.Bytes(), bb.Bytes())
}

// encodeRecord is the exact bytes a record is written as (the same form
// fsutil.WriteJSONAtomic writes), so a readback can compare against it.
func encodeRecord(v any) ([]byte, error) {
	switch r := v.(type) {
	case *OutRecord:
		if r != nil {
			return encodeOutRecord(r)
		}
	case OutRecord:
		return encodeOutRecord(&r)
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// outRecordWire is the explicit on-disk shape of OutRecord. Its fields and
// JSON tags mirror OutRecord exactly; raw fields are validated and written
// verbatim by writeWireField rather than re-indented or substituted as text.
type outRecordWire struct {
	MsgID            string               `json:"msg_id"`
	Peer             string               `json:"peer"`
	Kind             envelope.Kind        `json:"kind"`
	IsReceipt        bool                 `json:"is_receipt,omitempty"`
	ReceiptFor       string               `json:"receipt_for,omitempty"`
	FromAgent        string               `json:"from_agent,omitempty"`
	ToAgent          string               `json:"to_agent,omitempty"`
	CorrelationID    string               `json:"correlation_id,omitempty"`
	IdempotencyKey   string               `json:"idempotency_key,omitempty"`
	PayloadHash      string               `json:"payload_hash"`
	BlobHashes       []string             `json:"blob_hashes,omitempty"`
	ContentType      string               `json:"content_type"`
	ContentTypeKnown bool                 `json:"content_type_known"`
	CreatedAt        string               `json:"created_at"`
	Deadline         time.Time            `json:"deadline"`
	State            envelope.SenderState `json:"state"`
	Attempts         int                  `json:"attempts"`
	RetryCount       int                  `json:"retry_count,omitempty"`
	NextAttempt      time.Time            `json:"next_attempt,omitempty"`
	FirstAttemptAt   string               `json:"first_attempt_at,omitempty"`
	LastAttemptAt    string               `json:"last_attempt_at,omitempty"`
	Path             string               `json:"path,omitempty"`
	AcceptedAt       string               `json:"accepted_at,omitempty"`
	ProcessedAt      string               `json:"processed_at,omitempty"`
	Outcome          string               `json:"outcome,omitempty"`
	OutcomeAt        string               `json:"outcome_at,omitempty"`
	OutcomeDetail    string               `json:"outcome_detail,omitempty"`
	Reason           string               `json:"reason,omitempty"`
	RequirePath      bool                 `json:"require_path,omitempty"`
	HubDeposited     time.Time            `json:"hub_deposited,omitzero"`
	HubNext          time.Time            `json:"hub_next,omitzero"`
	HubGeneration    string               `json:"hub_generation,omitempty"`
	Receipts         []json.RawMessage    `json:"receipts,omitempty"`
	ReceiptStages    []string             `json:"receipt_stages,omitempty"`
	Evidence         []json.RawMessage    `json:"evidence,omitempty"`
	History          []Transition         `json:"history"`
	Envelope         prettyRaw            `json:"envelope"`
	Protected        *protectedWire       `json:"protected,omitempty"`
}

// prettyRaw is a raw JSON value rendered with the historical indented layout
// (the envelope is not signature-hashed from its stored formatting, unlike
// receipts, evidence and credentials, which stay byte-for-byte verbatim).
type prettyRaw json.RawMessage

type protectedWire struct {
	Domain           string          `json:"domain"`
	RuleID           string          `json:"rule_id"`
	Issuer           string          `json:"issuer"`
	SubjectAgent     string          `json:"subject_agent"`
	Operation        string          `json:"operation"`
	MessageKind      string          `json:"message_kind"`
	RosterDigest     string          `json:"roster_digest"`
	PolicySeq        uint64          `json:"policy_seq"`
	PolicyDigest     string          `json:"policy_digest"`
	EnvelopeDigest   string          `json:"envelope_digest"`
	ActionDigest     string          `json:"action_digest"`
	CredentialDigest string          `json:"credential_digest"`
	CredentialID     string          `json:"credential_id"`
	ProofID          string          `json:"proof_id"`
	CredentialExpiry time.Time       `json:"credential_expiry"`
	CredentialRaw    json.RawMessage `json:"credential,omitempty"`
}

var (
	rawMessageType    = reflect.TypeOf(json.RawMessage(nil))
	rawSliceType      = reflect.TypeOf([]json.RawMessage(nil))
	prettyRawType     = reflect.TypeOf(prettyRaw(nil))
	protectedWireType = reflect.TypeOf(protectedWire{})
)

func validateRawObject(field string, raw json.RawMessage) error {
	if len(raw) == 0 || !bytes.Equal(bytes.TrimSpace(raw), raw) {
		return fmt.Errorf("outbox %s: expected a valid JSON object without surrounding whitespace", field)
	}
	if raw[0] != '{' || raw[len(raw)-1] != '}' || !json.Valid(raw) {
		return fmt.Errorf("outbox %s: expected a valid JSON object", field)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return fmt.Errorf("outbox %s: %w", field, err)
	}
	return nil
}

func toOutRecordWire(r *OutRecord) (*outRecordWire, error) {
	w := &outRecordWire{
		MsgID: r.MsgID, Peer: r.Peer, Kind: r.Kind, IsReceipt: r.IsReceipt,
		ReceiptFor: r.ReceiptFor, FromAgent: r.FromAgent, ToAgent: r.ToAgent,
		CorrelationID: r.CorrelationID, IdempotencyKey: r.IdempotencyKey,
		PayloadHash: r.PayloadHash, BlobHashes: r.BlobHashes,
		ContentType: r.ContentType, ContentTypeKnown: r.ContentTypeKnown,
		CreatedAt: r.CreatedAt, Deadline: r.Deadline, State: r.State,
		Attempts: r.Attempts, RetryCount: r.RetryCount, NextAttempt: r.NextAttempt,
		FirstAttemptAt: r.FirstAttemptAt, LastAttemptAt: r.LastAttemptAt,
		Path: r.Path, AcceptedAt: r.AcceptedAt, ProcessedAt: r.ProcessedAt,
		Outcome: r.Outcome, OutcomeAt: r.OutcomeAt, OutcomeDetail: r.OutcomeDetail,
		Reason: r.Reason, RequirePath: r.RequirePath, HubDeposited: r.HubDeposited,
		HubNext: r.HubNext, HubGeneration: r.HubGeneration,
		Receipts: r.Receipts, ReceiptStages: r.ReceiptStages, Evidence: r.Evidence,
		History: r.History, Envelope: prettyRaw(r.Envelope),
	}
	for i, raw := range w.Receipts {
		if err := validateRawObject(fmt.Sprintf("receipts[%d]", i), raw); err != nil {
			return nil, err
		}
	}
	for i, raw := range w.Evidence {
		if err := validateRawObject(fmt.Sprintf("evidence[%d]", i), raw); err != nil {
			return nil, err
		}
	}
	if r.Envelope != nil && !json.Valid(r.Envelope) {
		return nil, fmt.Errorf("outbox envelope: invalid JSON")
	}
	if r.Protected != nil {
		p := r.Protected
		w.Protected = &protectedWire{
			Domain: p.Domain, RuleID: p.RuleID, Issuer: p.Issuer,
			SubjectAgent: p.SubjectAgent, Operation: p.Operation,
			MessageKind: p.MessageKind, RosterDigest: p.RosterDigest,
			PolicySeq: p.PolicySeq, PolicyDigest: p.PolicyDigest,
			EnvelopeDigest: p.EnvelopeDigest, ActionDigest: p.ActionDigest,
			CredentialDigest: p.CredentialDigest, CredentialID: p.CredentialID,
			ProofID: p.ProofID, CredentialExpiry: p.CredentialExpiry,
			CredentialRaw: p.CredentialRaw,
		}
		if len(p.CredentialRaw) > 0 {
			if err := validateRawObject("protected.credential", p.CredentialRaw); err != nil {
				return nil, err
			}
		}
	}
	return w, nil
}

func jsonFieldInfo(f reflect.StructField) (name string, omitEmpty, omitZero, skip bool) {
	tag := f.Tag.Get("json")
	if tag == "-" {
		return "", false, false, true
	}
	parts := strings.Split(tag, ",")
	name = parts[0]
	if name == "" {
		name = f.Name
	}
	for _, opt := range parts[1:] {
		switch opt {
		case "omitempty":
			omitEmpty = true
		case "omitzero":
			omitZero = true
		}
	}
	return name, omitEmpty, omitZero, false
}

func isEmptyWireValue(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Bool:
		return !v.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return v.Uint() == 0
	case reflect.Float32, reflect.Float64:
		return v.Float() == 0
	case reflect.String:
		return v.Len() == 0
	case reflect.Slice, reflect.Map, reflect.Array:
		return v.Len() == 0
	case reflect.Ptr, reflect.Interface:
		return v.IsNil()
	}
	return false
}

// wireOptions controls deterministic historical encodings. zeroHub keeps the
// pre-fix serialization that wrote zero hub timestamps explicitly; it is used
// only to recognize rows written in that window.
type wireOptions struct{ zeroHub bool }

var timeType = reflect.TypeOf(time.Time{})

// zeroWireValue uses time.Time.IsZero for timestamps: a zero instant carrying
// a non-UTC location is still the zero instant, and JSON decoding would
// normalize it to UTC, so the structural reflect check would break round trips.
func zeroWireValue(v reflect.Value) bool {
	if v.Type() == timeType {
		return v.Interface().(time.Time).IsZero()
	}
	return v.IsZero()
}

func writeWireStruct(buf *bytes.Buffer, v reflect.Value, level int, opts wireOptions) error {
	t := v.Type()
	buf.WriteString("{\n")
	written := 0
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.PkgPath != "" {
			continue
		}
		name, omitEmpty, omitZero, skip := jsonFieldInfo(f)
		if skip {
			continue
		}
		fv := v.Field(i)
		keepZeroHub := opts.zeroHub && (f.Name == "HubDeposited" || f.Name == "HubNext")
		if (omitEmpty && isEmptyWireValue(fv)) || (omitZero && zeroWireValue(fv) && !keepZeroHub) {
			continue
		}
		if written > 0 {
			buf.WriteString(",\n")
		}
		buf.WriteString(strings.Repeat("  ", level+1))
		key, err := json.Marshal(name)
		if err != nil {
			return err
		}
		buf.Write(key)
		buf.WriteString(": ")
		if err := writeWireField(buf, fv, level+1, opts); err != nil {
			return err
		}
		written++
	}
	if written > 0 {
		buf.WriteByte('\n')
	}
	buf.WriteString(strings.Repeat("  ", level))
	buf.WriteByte('}')
	return nil
}

func writePrettyJSON(buf *bytes.Buffer, compact []byte, level int) error {
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, compact, "", "  "); err != nil {
		return err
	}
	b := pretty.Bytes()
	for i, c := range b {
		if i > 0 && b[i-1] == '\n' {
			buf.WriteString(strings.Repeat("  ", level))
		}
		buf.WriteByte(c)
	}
	return nil
}

func writeWireField(buf *bytes.Buffer, v reflect.Value, level int, opts wireOptions) error {
	if v.Type() == prettyRawType {
		if v.IsNil() {
			buf.WriteString("null")
			return nil
		}
		compact, err := json.Marshal(json.RawMessage(v.Bytes()))
		if err != nil {
			return err
		}
		return writePrettyJSON(buf, compact, level)
	}
	if v.Type() == rawMessageType {
		if v.IsNil() {
			buf.WriteString("null")
			return nil
		}
		buf.Write(v.Bytes())
		return nil
	}
	if v.Type() == rawSliceType {
		if v.IsNil() {
			buf.WriteString("null")
			return nil
		}
		buf.WriteByte('[')
		if v.Len() == 0 {
			buf.WriteByte(']')
			return nil
		}
		buf.WriteByte('\n')
		for i := 0; i < v.Len(); i++ {
			if i > 0 {
				buf.WriteString(",\n")
			}
			buf.WriteString(strings.Repeat("  ", level+1))
			elem := v.Index(i)
			if elem.IsNil() {
				return fmt.Errorf("outbox raw value %d: expected a valid JSON object", i)
			}
			buf.Write(elem.Bytes())
		}
		buf.WriteByte('\n')
		buf.WriteString(strings.Repeat("  ", level))
		buf.WriteByte(']')
		return nil
	}
	if v.Kind() == reflect.Ptr && v.Type().Elem() == protectedWireType {
		if v.IsNil() {
			buf.WriteString("null")
			return nil
		}
		return writeWireStruct(buf, v.Elem(), level, opts)
	}
	if v.Type() == protectedWireType {
		return writeWireStruct(buf, v, level, opts)
	}
	compact, err := json.Marshal(v.Interface())
	if err != nil {
		return err
	}
	return writePrettyJSON(buf, compact, level)
}

// encodeOutRecord serializes one outbox row structurally while preserving its
// receipt, evidence and protected-credential RawMessage fields byte-for-byte
// (the envelope keeps its historical indented layout, not the input bytes).
// Receipt digests are taken over the raw receiver-signed bytes, so re-indenting
// those bytes on disk would change every digest across a restart. Raw values
// are validated as JSON objects without surrounding whitespace before
// embedding; user strings are ordinary JSON string fields and can never
// collide with them.
func encodeOutRecord(r *OutRecord) ([]byte, error) { return encodeOutRecordWith(r, wireOptions{}) }

// encodeOutRecordZeroHub is the exact encoding written by builds whose wire
// struct serialized zero hub timestamps (the legacy-compatibility window).
func encodeOutRecordZeroHub(r *OutRecord) ([]byte, error) {
	return encodeOutRecordWith(r, wireOptions{zeroHub: true})
}

func encodeOutRecordWith(r *OutRecord, opts wireOptions) ([]byte, error) {
	w, err := toOutRecordWire(r)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := writeWireStruct(&buf, reflect.ValueOf(w).Elem(), 0, opts); err != nil {
		return nil, err
	}
	// A raw value that is valid standalone can exceed the decoder's nesting
	// limit once embedded, so validate the complete record before writing it.
	if !json.Valid(buf.Bytes()) {
		return nil, fmt.Errorf("outbox record: encoded row is not valid JSON")
	}
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

// confirmOutboxDurableLocked reads the outbox file back and syncs its
// directory. Caller holds s.mu. A mismatch, a missing file, or a failed sync
// means the hub copy must not be acknowledged.
func (s *Store) confirmOutboxDurableLocked(id string, raw []byte) error {
	r, ok := s.out[id]
	// A reload indents the envelope. Compact removes that whitespace and
	// leaves number literals, duplicate keys, and member order unchanged.
	if !ok || !sameJSON(r.Envelope, raw) {
		return ErrNotFound
	}
	// The file is the indented record, so its envelope bytes are not the
	// compact raw value. Compare the file with the encoding of the stored
	// row, which is what a restart would load, and require that row's
	// envelope to be raw.
	want, err := encodeRecord(r)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNotDurable, err)
	}
	body, err := os.ReadFile(s.outPath(id))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNotDurable, err)
	}
	if !bytes.Equal(body, want) {
		return fmt.Errorf("%w: outbox file does not match the receipt", ErrNotDurable)
	}
	if d, err := fsutil.SyncDir(filepath.Join(s.dir, "outbox")); err != nil {
		return fmt.Errorf("%w: %w", ErrNotDurable, err)
	} else if d != fsutil.DurabilityFull {
		return fmt.Errorf("%w: outbox directory durability unavailable", ErrNotDurable)
	}
	return nil
}

// PutOutDurable stores r, or proves that the row already stored under r.MsgID
// still has r.Envelope on disk. The duplicate check, the file read-back, and
// the directory sync share one lock. A nil error is the only result that
// proves the receipt is durable.
func (s *Store) PutOutDurable(r *OutRecord) error {
	if s.readOnly {
		return ErrNotDurable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.out[r.MsgID]; ok {
		if existing.Kind != r.Kind || existing.IsReceipt != r.IsReceipt ||
			existing.Peer != r.Peer || existing.ReceiptFor != r.ReceiptFor || (r.IsReceipt && existing.CorrelationID != r.CorrelationID) {
			return ErrDuplicate
		}
		if err := s.confirmOutboxDurableLocked(r.MsgID, r.Envelope); err != nil {
			return fmt.Errorf("%w: %w", ErrDuplicate, err)
		}
		return nil
	}
	err := s.writeCheckedMode(s.outPath(r.MsgID), r, true)
	if err != nil && !errors.Is(err, ErrNotDurable) {
		return err
	}
	s.out[r.MsgID] = cloneOut(r)
	s.Audit(map[string]any{"side": "sender", "event": "enqueue", "msg_id": r.MsgID, "peer": r.Peer, "kind": r.Kind, "state": r.State})
	return err
}

// writeChecked writes v to path, and if the write reports an error reads the
// file back (SPEC 5, write durability). When the file already holds exactly
// what was written - the rename landed and a later step, such as the
// directory sync, failed - the record is in place and a restart will load it:
// the result is ErrNotDurable wrapped with the cause. Otherwise the write did
// not take effect and the plain error is returned.
func (s *Store) writeChecked(path string, v any) error {
	return s.writeCheckedMode(path, v, false)
}

func (s *Store) writeCheckedMode(path string, v any, requireFull bool) error {
	err := s.writeMode(path, v, requireFull)
	if err == nil || s.readOnly {
		return err
	}
	want, merr := encodeRecord(v)
	if merr != nil {
		return err
	}
	if got, rerr := os.ReadFile(path); rerr == nil && bytes.Equal(got, want) {
		return fmt.Errorf("%w: %w", ErrNotDurable, err)
	}
	return err
}

func cloneOut(r *OutRecord) *OutRecord {
	c := *r
	if r.Protected != nil {
		b := *r.Protected
		c.Protected = &b
		c.Envelope = bytes.Clone(r.Envelope)
	}
	c.Receipts = append([]json.RawMessage(nil), r.Receipts...)
	c.Evidence = append([]json.RawMessage(nil), r.Evidence...)
	c.History = append([]Transition(nil), r.History...)
	return &c
}

func cloneIn(r *InRecord) *InRecord {
	c := *r
	if r.Claim != nil {
		cl := *r.Claim
		c.Claim = &cl
	}
	c.PendingReceipt = append(json.RawMessage(nil), r.PendingReceipt...)
	c.PendingOutcome = append(json.RawMessage(nil), r.PendingOutcome...)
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
	_, _, err := s.putOut(r, false)
	return err
}

// FindOutByIdem returns the oldest outbox row that carries key. The empty key
// matches nothing: a send without an idempotency key is always a new message.
// Receipt rows are not candidates. The returned row is a copy.
func (s *Store) FindOutByIdem(key string) (*OutRecord, bool) {
	if key == "" {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.outByIdem(key)
	if r == nil {
		return nil, false
	}
	return cloneOut(r), true
}

// PutOutNew commits r, unless r.IdempotencyKey is already present on an outbox
// row. In that case it writes nothing and returns the existing row. An empty
// key always inserts. The check and the insert share the store lock so two
// retries cannot both become a row.
func (s *Store) PutOutNew(r *OutRecord) (stored *OutRecord, reused bool, err error) {
	return s.putOut(r, true)
}

func (s *Store) putOut(r *OutRecord, once bool) (stored *OutRecord, reused bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if once && r.IdempotencyKey != "" {
		if prev := s.outByIdem(r.IdempotencyKey); prev != nil {
			return cloneOut(prev), true, nil
		}
	}
	if _, ok := s.out[r.MsgID]; ok {
		return nil, false, ErrDuplicate
	}
	err = s.writeChecked(s.outPath(r.MsgID), r)
	if err != nil && !errors.Is(err, ErrNotDurable) {
		return nil, false, err
	}
	// Written (durably, or in place but not proven durable): memory follows
	// the disk, because a restart will load the file.
	s.out[r.MsgID] = cloneOut(r)
	s.Audit(map[string]any{"side": "sender", "event": "enqueue", "msg_id": r.MsgID, "peer": r.Peer, "kind": r.Kind, "state": r.State})
	return cloneOut(r), false, err
}

// Final includes admission for protected sends. Ordinary acceptance still
// awaits the application lifecycle receipts.
func (r *OutRecord) Final() bool {
	return r.State.Final() || r.Kind == envelope.KindProtected && r.State == envelope.Accepted
}

// Ordinary reports whether the bytes agree with both outbox labels.
func (r *OutRecord) Ordinary() bool {
	return r.OrdinaryEnvelope() != nil
}

// OrdinaryEnvelope also checks the receipt role and destination before returning parsed bytes.
func (r *OutRecord) OrdinaryEnvelope() *envelope.Envelope {
	if r.Protected != nil {
		return nil
	}
	e := envelope.ParseOrdinaryStored(r.Envelope, r.Kind)
	if e == nil || r.IsReceipt != (e.Kind == envelope.KindReceipt) ||
		(r.IsReceipt && (e.To != r.Peer || e.MsgID != r.MsgID || e.InReplyTo != r.ReceiptFor || e.CorrelationID != r.CorrelationID)) {
		return nil
	}
	return e
}

// StoredProtected reports whether the bytes agree with the protected label.
// A protected row is valid outbox state only when its document is a complete
// protected outer envelope bound to the row's stored identifiers.
func (r *OutRecord) StoredProtected() bool {
	if r == nil || r.Kind != envelope.KindProtected || r.IsReceipt || r.IdempotencyKey == "" {
		return false
	}
	if envelope.ValidateProtectedOuter(r.Envelope) != nil {
		return false
	}
	e, err := envelope.Parse(r.Envelope)
	return err == nil && e.Kind == envelope.KindProtected && e.MsgID == r.MsgID &&
		e.To == r.Peer && e.FromAgent == r.FromAgent && e.ToAgent == r.ToAgent &&
		e.IdempotencyKey == r.IdempotencyKey
}

// outByIdem is the oldest non-receipt ordinary or protected row with key.
// Caller holds s.mu.
func (s *Store) outByIdem(key string) *OutRecord {
	var best *OutRecord
	for _, r := range s.out {
		if r.IsReceipt || r.IdempotencyKey != key || (!r.Ordinary() && !r.StoredProtected()) {
			continue
		}
		if best == nil || r.MsgID < best.MsgID {
			best = r
		}
	}
	return best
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

// SetOutboxTerminalHook installs a callback invoked once when an outbox row
// first reaches a terminal state. The callback runs after the store lock is
// released and must not call back into Store methods. A handler that needs to
// reconcile intents or evidence must defer that work to its caller instead of
// running it in this hook.
func (s *Store) SetOutboxTerminalHook(fn func(*OutRecord)) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.outboxTerminal = fn
	s.mu.Unlock()
}

// UpdateOut applies fn to an outbox row and persists it if fn returns nil.
func (s *Store) UpdateOut(id string, fn func(r *OutRecord) error) error {
	return s.updateOutMode(id, fn, false)
}

// UpdateOutDurable is UpdateOut for protected rows whose receipt-derived state
// requires full directory durability; a weaker verdict returns ErrNotDurable.
func (s *Store) UpdateOutDurable(id string, fn func(r *OutRecord) error) error {
	return s.updateOutMode(id, fn, true)
}

func (s *Store) updateOutMode(id string, fn func(r *OutRecord) error, requireFull bool) error {
	s.mu.Lock()
	cur, ok := s.out[id]
	if !ok {
		s.mu.Unlock()
		return ErrNotFound
	}
	c := cloneOut(cur)
	before := c.State
	if err := fn(c); err != nil {
		s.mu.Unlock()
		return err
	}
	werr := s.writeCheckedMode(s.outPath(id), c, requireFull)
	if werr != nil && !errors.Is(werr, ErrNotDurable) {
		s.mu.Unlock()
		return werr
	}
	s.out[id] = c // memory follows the disk, as in PutOut
	terminal := !cur.Final() && c.Final()
	hook := s.outboxTerminal
	if c.State != before {
		_ = s.Audit(map[string]any{"side": "sender", "event": "state", "msg_id": id, "peer": c.Peer,
			"from_state": before, "state": c.State, "attempts": c.Attempts})
	}
	s.mu.Unlock()
	if terminal && hook != nil {
		hook(cloneOut(c))
	}
	return werr
}

// InRef names one inbox row without cloning its envelope or plaintext.
type InRef struct {
	From  string
	MsgID string
}

// OutIDs returns the IDs of outbox rows matching keep without cloning rows.
// keep is called with the store lock held and must not call Store methods.
func (s *Store) OutIDs(keep func(r *OutRecord) bool) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]string, 0)
	for _, r := range s.out {
		if keep == nil || keep(r) {
			ids = append(ids, r.MsgID)
		}
	}
	sort.Strings(ids)
	return ids
}

// InRefs returns lightweight references to inbox rows matching keep without
// cloning rows. keep is called with the store lock held and must not call
// Store methods.
func (s *Store) InRefs(keep func(r *InRecord) bool) []InRef {
	s.mu.Lock()
	defer s.mu.Unlock()
	refs := make([]InRef, 0)
	for _, r := range s.in {
		if keep == nil || keep(r) {
			refs = append(refs, InRef{From: r.From, MsgID: r.MsgID})
		}
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].From != refs[j].From {
			return refs[i].From < refs[j].From
		}
		return refs[i].MsgID < refs[j].MsgID
	})
	return refs
}

// GetIn returns a copy of the inbox row for one sender and message id.
func (s *Store) GetIn(from, id string) (*InRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.in[from+"/"+id]
	if !ok {
		return nil, false
	}
	return cloneIn(r), true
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

// ListOutPrefix returns copies of at most maxN matching outbox rows with the
// smallest message IDs, in the same oldest-first order as ListOut. It avoids
// cloning and sorting the whole outbox when a sync cycle only needs one bounded
// batch from a potentially large backlog.
func (s *Store) ListOutPrefix(keep func(r *OutRecord) bool, maxN int) []*OutRecord {
	if maxN <= 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	selected := make([]*OutRecord, 0, maxN)
	for _, r := range s.out {
		if keep != nil && !keep(r) {
			continue
		}
		// r.MsgID is unique because s.out is keyed by it.
		idx := sort.Search(len(selected), func(i int) bool { return selected[i].MsgID > r.MsgID })
		if idx >= maxN {
			continue
		}
		selected = append(selected, nil)
		copy(selected[idx+1:], selected[idx:])
		selected[idx] = r
		if len(selected) > maxN {
			selected = selected[:maxN]
		}
	}
	res := make([]*OutRecord, len(selected))
	for i, r := range selected {
		res[i] = cloneOut(r)
	}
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

// Put commits an inbox row, and with it any idempotency claim the row carries
// (InRecord.Claim): one file, one atomic write, so a row an agent can take
// always has its claim on disk. It reports store.ErrNotDurable when the file
// is in place but the write could not be proven durable; memory follows the
// disk in that case, as everywhere else in this store, and the caller must not
// acknowledge anything.
func (tx *InboxTx) Put(r *InRecord) error {
	s := tx.s
	if j := s.journalFor(); j != nil {
		// The journal is the authority: once this append is flushed the
		// acceptance is durable, whether or not the view lands.
		if err := j.append(&journalRecord{T: journalAccept, At: ids.Now(), From: r.From, MsgID: r.MsgID, Row: cloneIn(r)}); err != nil {
			return fmt.Errorf("inbox journal append for %s: %w", r.MsgID, err)
		}
		if err := s.writeChecked(s.inPath(r.From, r.MsgID), r); err != nil {
			// Written, not proven durable, is the normal Windows answer; a
			// write that failed outright leaves a row a restart rebuilds from
			// the journal. Neither refuses the acceptance.
			s.warn(fmt.Sprintf("inbox row %s: the view could not be proven durable (%v); the journal holds the acceptance", r.MsgID, err))
		}
		s.in[r.From+"/"+r.MsgID] = cloneIn(r)
		s.indexClaimLocked(r)
		return nil
	}
	err := tx.s.writeChecked(tx.s.inPath(r.From, r.MsgID), r)
	if err != nil && !errors.Is(err, ErrNotDurable) {
		return err
	}
	tx.s.in[r.From+"/"+r.MsgID] = cloneIn(r)
	tx.s.indexClaimLocked(r)
	return err
}

// SetAnswer replaces the stored row's answer in memory, without writing. It is
// for the one case in which the row's file is in place but its commit is not
// proven durable: the row must stay in the store (so a retry finds it and its
// claim, and no second task is made) while the sender is told to try again.
func (tx *InboxTx) SetAnswer(from, id string, a Answer) {
	if r, ok := tx.s.in[from+"/"+id]; ok {
		r.Answer = a
	}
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

// RepairClaims removes orphan claims (a claim of the older two-file form whose
// inbox row never landed) and returns how many. Claims carried inside a row
// cannot be orphaned, so on a data directory written by this version it finds
// nothing. It looks only at the in-memory index, so it is cheap enough for
// start-up.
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

// FindInAll returns every inbox row with msg_id id. The inbox is keyed by
// sender and id, so two peers can present the same id; a caller that must not
// let one peer's row decide a property of the thread uses this, not FindIn.
func (s *Store) FindInAll(id string) []*InRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return (&InboxTx{s: s}).FindInAll(id)
}

// FindInAll returns copies of all rows with this id under the transaction lock.
func (tx *InboxTx) FindInAll(id string) []*InRecord {
	var out []*InRecord
	for _, r := range tx.s.in {
		if r.MsgID == id {
			out = append(out, cloneIn(r))
		}
	}
	return out
}

// UpdateIn applies fn to an inbox row and persists it, keeping the claim index
// in step with the row it is derived from.
func (s *Store) UpdateIn(from, id string, fn func(r *InRecord) error) error {
	return s.WithInbox(func(tx *InboxTx) error {
		return tx.Update(from, id, fn)
	})
}

// Update persists a change under the same lock as the transaction's lookups.
func (tx *InboxTx) Update(from, id string, fn func(r *InRecord) error) error {
	s := tx.s
	cur, ok := s.in[from+"/"+id]
	if !ok {
		return ErrNotFound
	}
	c := cloneIn(cur)
	before := c.State
	if err := fn(c); err != nil {
		return err
	}
	werr := s.writeChecked(s.inPath(from, id), c)
	if werr != nil && !errors.Is(werr, ErrNotDurable) {
		return werr
	}
	if j := s.journalFor(); j != nil && (!bytes.Equal(cur.PendingReceipt, c.PendingReceipt) ||
		!bytes.Equal(cur.PendingOutcome, c.PendingOutcome)) {
		// The receipt this node owes (or its promotion) is one of the records
		// the journal is the authority for: it must be durable before the
		// transition is reported as done.
		if jerr := j.append(&journalRecord{T: journalUpdate, At: ids.Now(), From: from, MsgID: id, Row: cloneIn(c)}); jerr != nil {
			s.in[from+"/"+id] = c // the row is at least in place; memory follows the disk
			s.indexClaimLocked(c)
			return fmt.Errorf("inbox journal append for the receipt owed on %s: %w", id, jerr)
		}
	}
	s.in[from+"/"+id] = c // memory follows the disk, as in PutOut
	s.indexClaimLocked(c)
	if c.State != before {
		_ = s.Audit(map[string]any{"side": "receiver", "event": "state", "msg_id": id, "peer": from,
			"from_state": before, "state": c.State})
	}
	return werr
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
//
// A row that carries a claim does not take it with it: the row is removed only
// after the claim has been written as a standalone, Retained record, so the
// 30-day idempotency window survives the shorter inbox retention. If that
// write fails the row is kept and the next purge tries again; losing the claim
// would let a legitimate retry become a second task.
func (s *Store) Purge(now time.Time) PurgeResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	var res PurgeResult
	legacy := make(map[string][]*IdemRecord)
	for _, ir := range s.idem {
		owner := ir.From + "/" + ir.MsgID
		if row := s.in[owner]; row != nil && now.After(row.Deadline.Add(inboxKeep)) {
			legacy[owner] = append(legacy[owner], ir)
		}
	}
	tx := InboxTx{s: s}
purgeRows:
	for k, r := range s.in {
		if now.After(r.Deadline.Add(inboxKeep)) {
			ordinary := envelope.OrdinaryStored(r.Envelope, r.Kind)
			// Resolve legacy standalone claims before removing their evidence.
			// Keep the owner if the on-disk change fails so purge can retry.
			for _, ir := range legacy[k] {
				if !ordinary {
					if err := tx.DeleteIdem(ir.From, ir.Key); err != nil {
						continue purgeRows
					}
				} else if r.Claim == nil || r.Claim.Key != ir.Key {
					tomb := *ir
					tomb.Retained = true
					if err := tx.PutIdem(&tomb); err != nil {
						continue purgeRows
					}
				}
			}
			if ordinary && r.Claim != nil && r.Claim.Key != "" {
				tomb := &IdemRecord{From: r.From, Key: r.Claim.Key, MsgID: r.MsgID, At: r.Claim.At,
					Outcome: r.Claim.Outcome, Detail: r.Claim.Detail, Retained: true}
				if err := tx.PutIdem(tomb); err != nil {
					continue
				}
			}
			os.Remove(s.inPath(r.From, r.MsgID))
			delete(s.in, k)
			res.Inbox++
		}
	}
	for k, r := range s.out {
		if !r.Final() {
			continue
		}
		at, ok := outboxFinalAt(r)
		if !ok || now.Sub(at) <= OutboxRetention {
			continue
		}
		// Keep the request binding and signed evidence for the full dedupe
		// window after delivery ends. A proof cannot outlive its deadline.
		if r.Kind == envelope.KindProtected || r.Protected != nil || r.State == envelope.Expired {
			if now.Sub(at) <= DedupWindow || !now.After(r.Deadline.Add(60*time.Second)) ||
				(r.Protected != nil && !now.After(r.Protected.CredentialExpiry.Add(60*time.Second))) {
				continue
			}
			if s.outboxPurgeGate != nil && (r.Kind == envelope.KindProtected || r.Protected != nil) &&
				!s.outboxPurgeGate(cloneOut(r), now) {
				continue
			}
		}
		os.Remove(s.outPath(r.MsgID))
		delete(s.out, k)
		res.Outbox++
		_ = s.Audit(map[string]any{"side": "store", "event": "outbox_purged",
			"msg_id": r.MsgID, "peer": r.Peer, "state": string(r.State)})
	}
	for k, r := range s.idem {
		if now.Sub(r.At) > DedupWindow {
			os.Remove(s.idemPath(r.From, r.Key))
			delete(s.idem, k)
			res.Idem++
		}
	}
	return res
}

// outboxFinalAt is when an outbox row entered its final state. History is
// written with every transition; row fields from older builds are fallbacks.
func outboxFinalAt(r *OutRecord) (time.Time, bool) {
	for i := len(r.History) - 1; i >= 0; i-- {
		if t, err := ids.Parse(r.History[i].At); err == nil {
			return t, true
		}
	}
	for _, raw := range []string{r.OutcomeAt, r.AcceptedAt, r.CreatedAt} {
		if t, err := ids.Parse(raw); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// Audit appends one JSON line to log/audit.log and does not return until the
// line is durable. An error says the line is not on stable storage: the caller
// must not treat the event as recorded. Read-only stores (the offline audit)
// keep no log and return nil.
func (s *Store) Audit(ev map[string]any) error {
	if s.readOnly {
		return nil
	}
	ev["ts"] = ids.Now()
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	_ = s.rotateAuditLocked(time.Now(), AuditRotateBytes, AuditRetainAge)
	_, statErr := os.Stat(s.auditLog)
	created := errors.Is(statErr, os.ErrNotExist)
	f, err := os.OpenFile(s.auditLog, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := fsutil.SyncFile(f); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if created {
		// The entry for a file made just now is durable only once its
		// directory is synced.
		_, err := fsutil.SyncDir(filepath.Dir(s.auditLog))
		return err
	}
	return nil
}

// EnqueuedIDs returns the message IDs every "enqueue" line in audit.log names,
// in file order and without repeats. PutOut writes that line only after the
// row's file is in place, so an enqueued ID with no outbox row names a row
// that has since vanished.
func EnqueuedIDs(dataDir string) ([]string, error) {
	var ids []string
	seen := map[string]bool{}
	purged := map[string]bool{}
	err := scanAuditFiles(dataDir, func(line []byte) {
		var ev struct {
			Side  string `json:"side"`
			Event string `json:"event"`
			MsgID string `json:"msg_id"`
		}
		if json.Unmarshal(line, &ev) != nil || ev.MsgID == "" {
			return
		}
		switch ev.Event {
		case "enqueue":
			if !seen[ev.MsgID] {
				seen[ev.MsgID] = true
				ids = append(ids, ev.MsgID)
			}
		case "outbox_purged":
			purged[ev.MsgID] = true
		}
	})
	if err != nil {
		return nil, err
	}
	if len(purged) == 0 {
		return ids, nil
	}
	out := ids[:0]
	for _, id := range ids {
		if !purged[id] {
			out = append(out, id)
		}
	}
	return out, nil
}

// AuditLines returns audit.log lines mentioning msgID.
func AuditLines(dataDir, msgID string) ([]json.RawMessage, error) {
	var res []json.RawMessage
	err := scanAuditFiles(dataDir, func(line []byte) {
		if bytes.Contains(line, []byte(msgID)) {
			res = append(res, json.RawMessage(line))
		}
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}
