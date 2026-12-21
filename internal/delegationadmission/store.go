// Package delegationadmission records receiver decisions for already verified
// requests. All claims and original receipts are retained indefinitely.
package delegationadmission

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

var (
	ErrInvalid         = errors.New("invalid admission state")
	ErrReplay          = fmt.Errorf("%w: credential or proof already consumed", ErrInvalid)
	ErrRequestConflict = fmt.Errorf("%w: conflicting request binding", ErrInvalid)
	ErrCorrupt         = fmt.Errorf("%w: corrupt admission journal", ErrInvalid)
	digestRe           = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	keyIDRe            = regexp.MustCompile(`^sha256:[0-9a-f]{32}$`)
)

// Heads identifies the roster and policy used at admission.
type Heads struct {
	RosterSeq    uint64 `json:"roster_seq"`
	RosterDigest string `json:"roster_digest"`
	PolicySeq    uint64 `json:"policy_seq"`
	PolicyDigest string `json:"policy_digest"`
}

// Record binds a verified request to its original admission decision.
type Record struct {
	Seq                uint64          `json:"seq"`
	Domain             string          `json:"domain"`
	OriginNode         string          `json:"origin_node"`
	ReceiverNode       string          `json:"receiver_node"`
	RequestID          string          `json:"request_id"`
	SubjectNode        string          `json:"subject_node"`
	Agent              string          `json:"agent"`
	Destination        string          `json:"destination"`
	CredentialID       string          `json:"credential_id"`
	CredentialIssuer   string          `json:"credential_issuer"`
	CredentialDigest   string          `json:"credential_digest"`
	CredentialNotAfter string          `json:"credential_not_after"`
	ProofID            string          `json:"proof_id"`
	CallerKey          string          `json:"caller_key"`
	MsgID              string          `json:"msg_id"`
	From               string          `json:"from"`
	IdempotencyKey     string          `json:"idempotency_key"`
	ActionDigest       string          `json:"action_digest"`
	EnvelopeDigest     string          `json:"envelope_digest"`
	Heads              Heads           `json:"heads"`
	Receipt            json.RawMessage `json:"receipt"`
	AdmittedAt         string          `json:"admitted_at"`
}

func validToken(v string) bool {
	return v != "" && len(v) <= 128 && utf8.ValidString(v) && strings.IndexFunc(v, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) < 0
}

func validUUIDv7(s string) bool {
	return ids.ValidateUUIDv7(s) == nil && strings.ToLower(s) == s
}

func (r Record) validate() error {
	switch {
	case !validToken(r.Domain):
		return fmt.Errorf("%w: domain", ErrInvalid)
	case !identity.ValidNodeID(r.OriginNode) || !identity.ValidNodeID(r.ReceiverNode) ||
		!identity.ValidNodeID(r.SubjectNode) || !identity.ValidNodeID(r.From) || !identity.ValidAgentName(r.Agent):
		return fmt.Errorf("%w: node or agent", ErrInvalid)
	case !validUUIDv7(r.RequestID) || !validUUIDv7(r.MsgID) || r.RequestID == r.MsgID || r.IdempotencyKey != r.RequestID:
		return fmt.Errorf("%w: request or transport id", ErrInvalid)
	case !digestRe.MatchString(r.CredentialDigest) || !digestRe.MatchString(r.ActionDigest) ||
		!digestRe.MatchString(r.EnvelopeDigest) || !digestRe.MatchString(r.Heads.RosterDigest) ||
		!digestRe.MatchString(r.Heads.PolicyDigest) || !keyIDRe.MatchString(r.CallerKey):
		return fmt.Errorf("%w: digest or caller key", ErrInvalid)
	case !validUUIDv7(r.CredentialID) || !validUUIDv7(r.ProofID) ||
		!validToken(r.Destination) || !validToken(r.CredentialIssuer):
		return fmt.Errorf("%w: credential, proof, destination or issuer", ErrInvalid)
	}
	if t, err := ids.Parse(r.CredentialNotAfter); err != nil || ids.Format(t) != r.CredentialNotAfter {
		return fmt.Errorf("%w: credential_not_after", ErrInvalid)
	}
	if t, err := ids.Parse(r.AdmittedAt); err != nil || ids.Format(t) != r.AdmittedAt {
		return fmt.Errorf("%w: admitted_at", ErrInvalid)
	}
	if len(r.Receipt) > 64<<10 || !json.Valid(r.Receipt) || bytes.TrimSpace(r.Receipt)[0] != '{' {
		return fmt.Errorf("%w: receipt", ErrInvalid)
	}
	return nil
}

type requestKey struct{ domain, origin, id string }

// Store serializes access to a journal. Share one open store among callers.
// If another writer advances the journal, reopen to rebuild the indexes.
type Store struct {
	mu                    sync.Mutex
	lockPath              string
	file                  *os.File
	size, end             int64 // Physical size and end of the last accepted record.
	needsNewline          bool
	requests              map[requestKey]*Record
	credentials, proofs   map[[3]string]bool
	subjects              map[[5]string]bool
	messages, idempotency map[[2]string]bool
}

func (r Record) key() requestKey { return requestKey{r.Domain, r.OriginNode, r.RequestID} }
func (r Record) clone() *Record  { r.Receipt = bytes.Clone(r.Receipt); return &r }

func (r Record) matches(b Record) bool {
	return r.key() == b.key() && r.ReceiverNode == b.ReceiverNode && r.SubjectNode == b.SubjectNode &&
		r.Agent == b.Agent && r.Destination == b.Destination && r.CredentialID == b.CredentialID &&
		r.CredentialIssuer == b.CredentialIssuer && r.CredentialDigest == b.CredentialDigest &&
		r.CredentialNotAfter == b.CredentialNotAfter && r.ProofID == b.ProofID && r.CallerKey == b.CallerKey &&
		r.MsgID == b.MsgID && r.From == b.From && r.IdempotencyKey == b.IdempotencyKey &&
		r.ActionDigest == b.ActionDigest && r.EnvelopeDigest == b.EnvelopeDigest
}

// claim uses the same scopes for replay and live admission. Publish
// only after a successful sync or while rebuilding from the journal.
func (s *Store) claim(r *Record, persist bool) error {
	cred := [3]string{r.Domain, r.CredentialIssuer, r.CredentialID}
	proof := [3]string{r.Domain, r.CallerKey, r.ProofID}
	subject := [5]string{r.Domain, r.SubjectNode, r.Agent, r.ReceiverNode, r.RequestID}
	msg := [2]string{r.From, r.MsgID}
	idem := [2]string{r.From, r.IdempotencyKey}
	if s.credentials[cred] || s.proofs[proof] {
		return ErrReplay
	}
	if s.requests[r.key()] != nil || s.subjects[subject] || s.messages[msg] || s.idempotency[idem] {
		return ErrRequestConflict
	}
	if persist {
		if err := s.appendRecord(*r); err != nil {
			return err
		}
	}
	s.requests[r.key()] = r
	s.credentials[cred], s.proofs[proof] = true, true
	s.subjects[subject], s.messages[msg], s.idempotency[idem] = true, true, true
	return nil
}

// Open creates the journal if necessary and reconstructs all claims.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{
		lockPath:    filepath.Join(dir, ".lock"),
		requests:    make(map[requestKey]*Record),
		credentials: make(map[[3]string]bool),
		proofs:      make(map[[3]string]bool),
		subjects:    make(map[[5]string]bool),
		messages:    make(map[[2]string]bool),
		idempotency: make(map[[2]string]bool),
	}
	unlock, err := lockStore(s.lockPath)
	if err != nil {
		return nil, err
	}
	defer unlock()
	s.file, err = os.OpenFile(filepath.Join(dir, "admission.journal"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	// Sync even on reopen in case a previous creation failed to sync.
	if _, err = fsutil.SyncDir(dir); err == nil {
		err = s.replay()
	}
	if err == nil {
		err = s.normalizeTail()
	}
	if err != nil {
		s.file.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) replay() error {
	reader := bufio.NewReader(s.file)
	for {
		line, err := reader.ReadBytes('\n')
		if err != nil && err != io.EOF {
			return err
		}
		s.size += int64(len(line))
		// A trailing fragment that is valid JSON but an invalid record
		// fails closed with ErrCorrupt below.
		if err == io.EOF && !json.Valid(line) {
			return nil
		}
		var r Record
		if json.Unmarshal(line, &r) != nil || r.Seq != uint64(len(s.requests))+1 || r.validate() != nil || s.claim(&r, false) != nil {
			return fmt.Errorf("%w at byte %d", ErrCorrupt, s.end)
		}
		s.end = s.size
		if err == io.EOF {
			s.needsNewline = true
			return nil
		}
	}
}

// Repair under the Open lock so a later append always changes the size
// observed by every open handle, even if it exactly replaces a torn tail.
func (s *Store) normalizeTail() error {
	switch {
	case s.size != s.end:
		if err := s.file.Truncate(s.end); err != nil {
			return err
		}
	case s.needsNewline:
		if _, err := s.file.WriteAt([]byte{'\n'}, s.end); err != nil {
			return err
		}
		s.end++
		s.needsNewline = false
	default:
		return nil
	}
	s.size = s.end
	return s.file.Sync()
}

// Close releases the journal handle.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := lockStore(s.lockPath)
	if err != nil {
		return errors.Join(err, s.file.Close())
	}
	defer unlock()
	return s.file.Close()
}

func (s *Store) lock() (func(), error) {
	unlock, err := lockStore(s.lockPath)
	if err != nil {
		return nil, err
	}
	info, err := s.file.Stat()
	if err != nil {
		unlock()
		return nil, err
	}
	if info.Size() != s.size {
		unlock()
		return nil, errors.New("admission journal changed: reopen store")
	}
	return unlock, nil
}

// Lookup returns a private copy of the original decision, if present.
func (s *Store) Lookup(domain, originNode, requestID string) (*Record, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock()
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	r := s.requests[requestKey{domain, originNode, requestID}]
	if r == nil {
		return nil, false, nil
	}
	return r.clone(), true, nil
}

// Admit atomically claims a verified request or returns its original decision.
// The time parameter is reserved for retention.
func (s *Store) Admit(rec Record, now time.Time) (*Record, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock()
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	if err := rec.validate(); err != nil {
		return nil, false, err
	}
	if old := s.requests[rec.key()]; old != nil && old.matches(rec) {
		return old.clone(), false, nil
	}
	rec.Seq = uint64(len(s.requests)) + 1
	rec.Receipt = bytes.Clone(rec.Receipt)
	if err := s.claim(&rec, true); err != nil {
		return nil, false, err
	}
	return rec.clone(), true, nil
}

func (s *Store) appendRecord(r Record) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return err
	}
	_, err := s.file.WriteAt(buf.Bytes(), s.end)
	if err == nil {
		err = s.file.Sync()
	}
	if err != nil {
		if rollbackErr := s.file.Truncate(s.end); rollbackErr != nil {
			return fmt.Errorf("admission journal needs reopen: %w", errors.Join(err, rollbackErr))
		}
		return err
	}
	s.end += int64(buf.Len())
	s.size = s.end
	return nil
}
