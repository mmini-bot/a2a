// Package delegationadmission records receiver decisions for already verified
// requests. All claims and original receipts are retained indefinitely.
package delegationadmission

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
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

var (
	ErrInvalid         = errors.New("invalid admission state")
	ErrReplay          = fmt.Errorf("%w: credential or proof already consumed", ErrInvalid)
	ErrRequestConflict = fmt.Errorf("%w: conflicting request binding", ErrInvalid)
	ErrCorrupt         = fmt.Errorf("%w: corrupt admission journal", ErrInvalid)
	digestRe           = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	keyIDRe            = regexp.MustCompile(`^sha256:[0-9a-f]{32}$`)
)

// Fault-injection seam for tests: it fires after one journal checkpoint is
// published during replay/settle and before the next journal is settled.
var faultAfterJournalCheckpointWrite func(name string) error
var faultAppendLineWrite func(name string) error
var faultAppendLineTruncate func(name string) error

// InjectFaultAppendLineWrite injects a write failure before the line bytes are
// written and returns a restore function.
func InjectFaultAppendLineWrite(fn func(name string) error) func() {
	prev := faultAppendLineWrite
	faultAppendLineWrite = fn
	return func() { faultAppendLineWrite = prev }
}

// InjectFaultAppendLineTruncate injects a failure of the rollback truncate
// after an append write/sync failure and returns a restore function.
func InjectFaultAppendLineTruncate(fn func(name string) error) func() {
	prev := faultAppendLineTruncate
	faultAppendLineTruncate = fn
	return func() { faultAppendLineTruncate = prev }
}

// InjectFaultAfterJournalCheckpointPublication installs the seam and returns
// a function restoring the previous one. Nothing in production calls it.
func InjectFaultAfterJournalCheckpointPublication(fn func(name string) error) func() {
	prev := faultAfterJournalCheckpointWrite
	faultAfterJournalCheckpointWrite = fn
	return func() { faultAfterJournalCheckpointWrite = prev }
}

// Heads identifies the roster and policy used at admission.
type Heads struct {
	RosterSeq    uint64 `json:"roster_seq"`
	RosterDigest string `json:"roster_digest"`
	PolicySeq    uint64 `json:"policy_seq"`
	PolicyDigest string `json:"policy_digest"`
}

// Record binds a verified request to its original admission decision.
type Record struct {
	Seq                uint64                 `json:"seq"`
	Domain             string                 `json:"domain"`
	OriginNode         string                 `json:"origin_node"`
	ReceiverNode       string                 `json:"receiver_node"`
	RequestID          string                 `json:"request_id"`
	SubjectNode        string                 `json:"subject_node"`
	Agent              string                 `json:"agent"`
	Destination        string                 `json:"destination"`
	CredentialID       string                 `json:"credential_id"`
	CredentialIssuer   string                 `json:"credential_issuer"`
	CredentialDigest   string                 `json:"credential_digest"`
	CredentialNotAfter string                 `json:"credential_not_after"`
	ProofID            string                 `json:"proof_id"`
	CallerKey          string                 `json:"caller_key"`
	MsgID              string                 `json:"msg_id"`
	From               string                 `json:"from"`
	IdempotencyKey     string                 `json:"idempotency_key"`
	ActionDigest       string                 `json:"action_digest"`
	EnvelopeDigest     string                 `json:"envelope_digest"`
	Heads              Heads                  `json:"heads"`
	Receipt            json.RawMessage        `json:"receipt"`
	AdmittedAt         string                 `json:"admitted_at"`
	Audit              *delegationaudit.Event `json:"audit"`
	// ProofDeadline is transient admission input; Admit requires it (along
	// with a trusted clock reading) under the store lock and it is not
	// journaled.
	ProofDeadline string `json:"-"`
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
	case r.From != r.OriginNode:
		return fmt.Errorf("%w: authenticated origin mismatch", ErrInvalid)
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
	if r.Heads.RosterSeq >= 1<<53 || r.Heads.PolicySeq >= 1<<53 {
		return fmt.Errorf("%w: heads sequence outside JCS range", ErrInvalid)
	}
	if len(r.Receipt) > 64<<10 || !json.Valid(r.Receipt) || bytes.TrimSpace(r.Receipt)[0] != '{' {
		return fmt.Errorf("%w: receipt", ErrInvalid)
	}
	e := r.Audit
	if err := e.Validate(); err != nil {
		return fmt.Errorf("%w: audit: %w", ErrInvalid, err)
	}
	ref, err := delegationaudit.CredentialReference(r.Domain, r.CredentialIssuer, r.CredentialID)
	if err != nil || e.CredentialReference != ref || e.Decision != "admission" ||
		(e.VerificationStage != "commit" && e.VerificationStage != "receipt") ||
		e.ReceiverNode != r.ReceiverNode || e.AuthenticatedNode != r.OriginNode ||
		e.CallerKID != r.CallerKey || e.Issuer != r.CredentialIssuer ||
		e.RepresentedAgent != r.Agent || e.DestinationAgent != r.Destination ||
		e.RequestID != r.RequestID || e.MsgID != r.MsgID || e.ActionDigest != r.ActionDigest ||
		e.RosterSeq != r.Heads.RosterSeq || e.RosterDigest != r.Heads.RosterDigest ||
		e.PolicySeq != r.Heads.PolicySeq || e.PolicyDigest != r.Heads.PolicyDigest {
		return fmt.Errorf("%w: audit binding", ErrInvalid)
	}
	return nil
}

type requestKey struct{ domain, origin, id string }

type journalState struct {
	name, checkpointPath string
	priv                 ed25519.PrivateKey
	prefix               hash.Hash
	seq, cpSeq           uint64
	cpDigest             string
	file                 *os.File
	size, end            int64 // Physical size and end of the last accepted record.
	needsNewline         bool
	broken               error
}

func newJournal(name, path string, priv ed25519.PrivateKey) journalState {
	return journalState{name: name, checkpointPath: path, priv: priv, prefix: sha256.New()}
}

// Store serializes both journals. Reopen after another writer advances either.
type Store struct {
	mu       sync.Mutex
	lockPath string
	journalState
	rejections            rejectionStore
	outcomes              outcomeStore
	fences                fenceStore
	localNode             string
	profile               string
	clock                 func() (delegationclock.TrustedTime, error)
	head                  *Record
	audit                 *delegationaudit.Stream
	pending               []*delegationaudit.Event
	auditIDs              map[string]bool
	requests              map[requestKey]*Record
	credentials, proofs   map[[3]string]bool
	subjects              map[[5]string]bool
	messages, idempotency map[[2]string]bool
	messageRecords        map[[2]string]*Record
}

func (r Record) key() requestKey { return requestKey{r.Domain, r.OriginNode, r.RequestID} }
func (r Record) clone() *Record {
	r.Receipt = bytes.Clone(r.Receipt)
	if r.Audit != nil {
		event := *r.Audit
		r.Audit = &event
	}
	return &r
}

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
	if s.auditIDs[r.Audit.EventID] || s.requests[r.key()] != nil || s.subjects[subject] || s.messages[msg] || s.idempotency[idem] ||
		s.rejections.messages[[2]string{r.OriginNode, r.MsgID}] {
		return ErrRequestConflict
	}
	if persist {
		if err := s.appendRecord(*r); err != nil {
			return err
		}
	}
	s.auditIDs[r.Audit.EventID] = true
	s.pending = append(s.pending, r.Audit)
	s.head = r
	s.requests[r.key()] = r
	s.credentials[cred], s.proofs[proof] = true, true
	s.subjects[subject], s.messages[msg], s.idempotency[idem] = true, true, true
	s.messageRecords[msg] = r
	return nil
}

// Create initializes both journals and their signed genesis checkpoints.
func Create(dir, checkpointPath string, priv ed25519.PrivateKey, audit *delegationaudit.Stream) (*Store, error) {
	return openStore(dir, checkpointPath, priv, audit, true)
}

// CreateWithOptions is Create with explicit local node, profile and clock options.
func CreateWithOptions(dir, checkpointPath string, priv ed25519.PrivateKey, audit *delegationaudit.Stream, opts ...Option) (*Store, error) {
	return openStore(dir, checkpointPath, priv, audit, true, opts...)
}

// Open verifies existing storage and checkpoints any complete suffix.
func Open(dir, checkpointPath string, priv ed25519.PrivateKey, audit *delegationaudit.Stream) (*Store, error) {
	s, err := openStore(dir, checkpointPath, priv, audit, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrMissing
	}
	return s, err
}

// OpenWithOptions is Open with explicit local node, profile and clock options.
func OpenWithOptions(dir, checkpointPath string, priv ed25519.PrivateKey, audit *delegationaudit.Stream, opts ...Option) (*Store, error) {
	s, err := openStore(dir, checkpointPath, priv, audit, false, opts...)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrMissing
	}
	return s, err
}

func openStore(dir, path string, priv ed25519.PrivateKey, audit *delegationaudit.Stream, create bool, opts ...Option) (*Store, error) {
	if audit == nil {
		return nil, fmt.Errorf("%w: missing audit stream", ErrInvalid)
	}
	if len(priv) != ed25519.PrivateKeySize || !bytes.Equal(priv, ed25519.NewKeyFromSeed(priv.Seed())) {
		return nil, fmt.Errorf("%w: private key", ErrInvalid)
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
		return nil, fmt.Errorf("%w: checkpoint directory", ErrInvalid)
	}
	journal := filepath.Join(dir, "admission.journal")
	rejectionPath := filepath.Join(dir, rejectionFileName)
	outcomePath := filepath.Join(dir, outcomeFileName)
	fencePath := filepath.Join(dir, fenceFileName)
	files := []string{journal, rejectionPath, outcomePath, fencePath, path, path + ".rejections", path + ".outcomes", path + fenceCheckpointSuffix}
	if !create {
		// Avoid creating even the lock file when storage is missing.
		for _, name := range files {
			if _, err := os.Stat(name); err != nil {
				return nil, err
			}
		}
	}
	if create {
		if info, statErr := os.Stat(dir); statErr == nil && info.IsDir() {
			if err := checkMode(dir, 0o700); err != nil {
				return nil, err
			}
		}
	}
	priv = bytes.Clone(priv)
	s := &Store{
		audit:        audit,
		auditIDs:     make(map[string]bool),
		journalState: newJournal("admission", path, priv),
		rejections: rejectionStore{
			journalState: newJournal("rejection", path+".rejections", priv),
			requests:     make(map[requestKey]*Rejection),
			messages:     make(map[[2]string]bool),
		},
		outcomes: outcomeStore{
			journalState: newJournal("outcome", path+".outcomes", priv),
			events:       make(map[string]*Outcome),
		},
		fences: fenceStore{
			journalState: newJournal("fence", path+fenceCheckpointSuffix, priv),
			requests:     make(map[requestKey]*Fence),
			messages:     make(map[[2]string]*Fence),
		},
		lockPath:       filepath.Join(dir, ".lock"),
		requests:       make(map[requestKey]*Record),
		credentials:    make(map[[3]string]bool),
		proofs:         make(map[[3]string]bool),
		subjects:       make(map[[5]string]bool),
		messages:       make(map[[2]string]bool),
		idempotency:    make(map[[2]string]bool),
		messageRecords: make(map[[2]string]*Record),
	}
	s.rejections.owner = s
	s.outcomes.owner = s
	s.fences.owner = s
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if create {
		// Let fsutil durably create any missing journal directory ancestors.
		if _, err = fsutil.CreateFileExclusive(s.lockPath, nil, 0600); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	unlock, err := lockStore(s.lockPath)
	if err != nil {
		return nil, err
	}
	defer unlock()
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if err := checkMode(dir, 0o700); err != nil {
		return nil, err
	}
	other, err := os.Stat(parent)
	if err == nil && os.SameFile(info, other) {
		return nil, fmt.Errorf("%w: checkpoint directory", ErrInvalid)
	}
	if err != nil && (!create || !errors.Is(err, os.ErrNotExist)) {
		return nil, err
	}
	if err == nil {
		if err := checkMode(parent, 0o700); err != nil {
			return nil, err
		}
	}
	if err := checkMode(s.lockPath, 0o600); err != nil {
		return nil, err
	}

	if create {
		for _, name := range files {
			if _, err := os.Lstat(name); err == nil {
				return nil, os.ErrExist
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
		if err := s.createJournals(dir, journal, rejectionPath, outcomePath, fencePath); err != nil {
			return nil, err
		}
	}
	for _, name := range files {
		if err := checkMode(name, 0600); err != nil {
			return nil, err
		}
	}
	if err := s.journalState.open(journal); err != nil {
		return nil, err
	}
	if err := s.rejections.open(rejectionPath); err != nil {
		s.file.Close()
		return nil, err
	}
	if err := s.outcomes.open(outcomePath); err != nil {
		s.file.Close()
		s.rejections.file.Close()
		return nil, err
	}
	if err := s.fences.open(fencePath); err != nil {
		s.file.Close()
		s.rejections.file.Close()
		s.outcomes.file.Close()
		return nil, err
	}
	if err := s.replay(); err != nil {
		s.file.Close()
		s.rejections.file.Close()
		s.outcomes.file.Close()
		s.fences.file.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) createJournals(dir, admission, rejection, outcome, fence string) (err error) {
	// Exclusive creation can fail after publication during directory sync.
	// Preserve each published checkpoint and its corresponding journal.
	for _, pair := range []struct{ journal, checkpoint string }{
		{admission, s.checkpointPath}, {rejection, s.rejections.checkpointPath},
		{outcome, s.outcomes.checkpointPath}, {fence, s.fences.checkpointPath},
	} {
		_, err = fsutil.CreateFileExclusive(pair.journal, nil, 0600)
		if errors.Is(err, os.ErrExist) {
			return err
		}
		defer func() {
			if err == nil {
				return
			}
			if _, statErr := os.Lstat(pair.checkpoint); errors.Is(statErr, os.ErrNotExist) {
				if removeErr := os.Remove(pair.journal); !errors.Is(removeErr, os.ErrNotExist) {
					_, syncErr := fsutil.SyncDir(dir)
					err = errors.Join(err, removeErr, syncErr)
				}
			}
		}()
		if err != nil {
			return err
		}
	}
	for _, j := range s.allJournals() {
		if err = j.writeCheckpoint(true); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) allJournals() []*journalState {
	return []*journalState{&s.journalState, &s.rejections.journalState, &s.outcomes.journalState, &s.fences.journalState}
}

func (s *journalState) open(path string) error {
	cp, err := s.readCheckpoint()
	if err != nil {
		return err
	}
	s.cpSeq, s.cpDigest = cp.Seq, cp.Digest
	s.file, err = os.OpenFile(path, os.O_RDWR, 0600)
	return err
}

var recordKeys = []string{"seq", "domain", "origin_node", "receiver_node", "request_id",
	"subject_node", "agent", "destination", "credential_id", "credential_issuer",
	"credential_digest", "credential_not_after", "proof_id", "caller_key", "msg_id", "from",
	"idempotency_key", "action_digest", "envelope_digest", "heads", "receipt", "admitted_at", "audit"}
var headKeys = []string{"roster_seq", "roster_digest", "policy_seq", "policy_digest"}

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

// decodeRecord requires one exact record object with exact heads members so
// duplicate, unknown or wrong-case names cannot reach the indexes.
func decodeRecord(line []byte) (Record, error) {
	var r Record
	v, err := jcs.Decode(line)
	if err != nil || !exactObject(v, recordKeys) {
		return r, fmt.Errorf("%w: record members", ErrCorrupt)
	}
	if obj, ok := v.(map[string]any); !ok || !exactObject(obj["heads"], headKeys) {
		return r, fmt.Errorf("%w: heads members", ErrCorrupt)
	}
	wire := struct {
		*Record
		Audit json.RawMessage `json:"audit"`
	}{Record: &r}
	if json.Unmarshal(line, &wire) != nil {
		return r, fmt.Errorf("%w: record type", ErrCorrupt)
	}
	r.Audit, err = delegationaudit.Parse(wire.Audit)
	if err != nil {
		return r, fmt.Errorf("%w: audit: %w", ErrCorrupt, err)
	}
	return r, nil
}

func checkMode(path string, want os.FileMode) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm() != want {
		return fmt.Errorf("%w: unsafe mode %v on %s", ErrInvalid, info.Mode().Perm(), path)
	}
	return nil
}

func (s *Store) replay() error {
	// Verify both anchors before publishing audit events or repairing either file.
	if err := s.scan(0, func(line []byte, seq uint64) bool {
		r, err := decodeRecord(line)
		if err != nil || r.Seq != seq || r.validate() != nil {
			return false
		}
		if s.profile == "first" && r.SubjectNode != r.OriginNode {
			return false
		}
		return s.claim(&r, false) == nil
	}); err != nil {
		return err
	}
	if err := s.rejections.replay(); err != nil {
		return err
	}
	if err := s.outcomes.replay(); err != nil {
		return err
	}
	if err := s.fences.replay(); err != nil {
		return err
	}
	for key := range s.messages {
		if s.rejections.messages[key] {
			return fmt.Errorf("%w: message exists in both journals", ErrCorrupt)
		}
	}
	for key := range s.fences.messages {
		// Section 8.6 excludes a fence conflicting with an admission record,
		// not with a rejection: a fence is allowed for an already rejected
		// message.
		if s.messageRecords[key] != nil {
			return fmt.Errorf("%w: fence conflicts with another journal", ErrCorrupt)
		}
	}
	for _, j := range s.allJournals() {
		// A visible suffix may still be in the page cache.
		if j.seq > j.cpSeq {
			if err := fsutil.SyncFile(j.file); err != nil {
				return err
			}
		}
	}
	if _, _, err := s.audit.Head(); err != nil {
		return err
	}
	if err := s.syncPending(); err != nil {
		return err
	}
	for _, j := range s.allJournals() {
		if err := j.settle(); err != nil {
			return err
		}
	}
	return nil
}

func (s *journalState) scan(limit int, accept func([]byte, uint64) bool) error {
	reader := bufio.NewReaderSize(s.file, max(4096, limit+1))
	for {
		var line []byte
		var err error
		if limit == 0 {
			line, err = reader.ReadBytes('\n')
		} else {
			line, err = reader.ReadSlice('\n')
			if err == bufio.ErrBufferFull || len(bytes.TrimSuffix(line, []byte{'\n'})) > limit {
				return ErrCorrupt
			}
		}
		if err != nil && err != io.EOF {
			return err
		}
		s.size += int64(len(line))
		// A trailing fragment that is valid JSON but an invalid record
		// fails closed with ErrCorrupt below.
		if err == io.EOF && !json.Valid(line) {
			// A complete rejection followed by garbage is not a torn record.
			if limit != 0 && json.NewDecoder(bytes.NewReader(line)).Decode(new(json.RawMessage)) == nil {
				return ErrCorrupt
			}
			break
		}
		if s.seq+1 == 0 || !accept(bytes.TrimSuffix(line, []byte{'\n'}), s.seq+1) {
			return fmt.Errorf("%w: %s at byte %d", ErrCorrupt, s.name, s.end)
		}
		s.seq++
		s.end = s.size
		if err == io.EOF {
			// Verify the normalized boundary before writing the missing newline.
			s.needsNewline = true
			line = append(line, '\n')
		}
		s.prefix.Write(line)
		if s.seq == s.cpSeq && s.digest() != s.cpDigest {
			return ErrCorrupt
		}
		if err == io.EOF {
			break
		}
	}
	if s.seq < s.cpSeq {
		return ErrRollback
	}
	return nil
}

func (s *journalState) settle() error {
	if err := s.normalizeTail(); err != nil {
		return err
	}
	if s.seq > s.cpSeq {
		if err := s.writeCheckpoint(false); err != nil {
			return err
		}
		if faultAfterJournalCheckpointWrite != nil {
			return faultAfterJournalCheckpointWrite(s.name)
		}
		return nil
	}
	// Settle the checkpoint entry itself before trusting an equal checkpoint.
	if _, err := fsutil.SyncDir(filepath.Dir(s.checkpointPath)); err != nil {
		return err
	}
	return nil
}

// Repair under the Open lock so a later append always changes the size
// observed by every open handle, even if it exactly replaces a torn tail.
func (s *journalState) normalizeTail() error {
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
	return fsutil.SyncFile(s.file)
}

// Close releases all journal handles.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := lockStore(s.lockPath)
	if err != nil {
		return errors.Join(err, s.file.Close(), s.rejections.file.Close(), s.outcomes.file.Close(), s.fences.file.Close())
	}
	defer unlock()
	return errors.Join(s.file.Close(), s.rejections.file.Close(), s.outcomes.file.Close(), s.fences.file.Close())
}

func (s *Store) lock() (func(), error) {
	unlock, err := lockStore(s.lockPath)
	if err != nil {
		return nil, err
	}
	for _, j := range s.allJournals() {
		if err := j.checkCurrent(); err != nil {
			unlock()
			return nil, err
		}
	}
	return unlock, nil
}

// checkCurrent detects a replaced file, a changed size or a changed on-disk
// checkpoint. It assumes an untrusted party cannot rewrite the journal in
// place at the same size while this handle is open; the signed checkpoint
// prefix check on the next Open detects such mutation.
func (s *journalState) checkCurrent() error {
	if s.broken != nil {
		return s.broken
	}
	info, err := s.file.Stat()
	if err != nil {
		return err
	}
	current, err := os.Stat(s.file.Name())
	if err != nil || !os.SameFile(info, current) || info.Size() != s.size {
		return fmt.Errorf("%s journal changed: reopen store", s.name)
	}
	cp, err := s.readCheckpoint()
	if err != nil || cp.Seq != s.cpSeq || cp.Digest != s.cpDigest {
		return fmt.Errorf("%s checkpoint changed: reopen store", s.name)
	}
	return nil
}

// Head returns a private copy of the last committed admission.
func (s *Store) Head() (*Record, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock()
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	if s.head == nil {
		return nil, false, nil
	}
	return s.head.clone(), true, nil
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
// Under the store lock it checks both fence indexes, requires a valid trusted
// clock reading and proof deadline, and refuses an expired credential or
// deadline under clock uncertainty. An audit or checkpoint failure leaves the
// admission committed. An exact retry repairs a missing update. If directory
// sync fails after rename, the disk checkpoint is ahead of tracked state and
// the caller must close and reopen the store. The time parameter is reserved
// for retention.
func (s *Store) Admit(rec Record, now time.Time) (*Record, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock()
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	if err := s.syncPending(); err != nil {
		return nil, false, err
	}
	if err := rec.validate(); err != nil {
		return nil, false, err
	}
	// Both fence indexes are checked before any time or expiry refusal so an
	// expired fenced credential still reports ErrFenced.
	if s.fences.requests[rec.key()] != nil || s.fences.messages[[2]string{rec.OriginNode, rec.MsgID}] != nil {
		return nil, false, ErrFenced
	}
	// Protected admissions fail closed: a missing or untrusted clock reading or
	// a missing proof deadline is a refusal, never a skipped check.
	if s.clock == nil {
		return nil, false, fmt.Errorf("%w: trusted clock unavailable", ErrInvalid)
	}
	trusted, err := s.clock()
	if err != nil {
		return nil, false, err
	}
	if trusted.Now.IsZero() {
		return nil, false, fmt.Errorf("%w: trusted clock reading is zero", ErrInvalid)
	}
	if _, err := delegationclock.NewTrusted(trusted.Now, trusted.Uncertainty); err != nil {
		return nil, false, err
	}
	now = trusted.Now.UTC()
	na, err := ids.Parse(rec.CredentialNotAfter)
	if err != nil || !now.Add(trusted.Uncertainty).Before(na) {
		return nil, false, fmt.Errorf("%w: credential not_after has not passed under clock uncertainty", ErrInvalid)
	}
	if rec.ProofDeadline == "" {
		return nil, false, fmt.Errorf("%w: proof deadline is missing", ErrInvalid)
	}
	pd, err := ids.Parse(rec.ProofDeadline)
	if err != nil || ids.Format(pd) != rec.ProofDeadline || !now.Add(trusted.Uncertainty).Before(pd) {
		return nil, false, fmt.Errorf("%w: proof deadline has passed under clock uncertainty", ErrInvalid)
	}
	if s.profile == "first" && rec.SubjectNode != rec.OriginNode {
		return nil, false, fmt.Errorf("%w: subject_node differs from origin_node", ErrInvalid)
	}
	if s.localNode != "" && rec.ReceiverNode != s.localNode {
		return nil, false, fmt.Errorf("%w: receiver_node does not match local node", ErrInvalid)
	}
	committed := s.requests[rec.key()]
	created := committed == nil || !committed.matches(rec)
	if created {
		committed = rec.clone()
		committed.Seq = s.seq + 1
		if err := s.claim(committed, true); err != nil {
			return nil, false, err
		}
	} else {
		s.pending = append(s.pending, committed.Audit)
	}
	if err := s.syncPending(); err != nil {
		return nil, false, err
	}
	if s.cpSeq < s.head.Seq {
		if err := s.writeCheckpoint(false); err != nil {
			return nil, false, err
		}
	}
	return committed.clone(), created, nil
}

// Leave the first failed event queued. Append can fail after committing the
// event, so always check its digest before attempting another append.
func (s *Store) syncPending() error {
	// Verify every queued event before publishing any of them. A conflict
	// later in the queue must not leave earlier events or the audit
	// checkpoint changed after Open fails.
	for _, e := range s.pending {
		got, found, err := s.audit.LookupDigest(e.EventID)
		if err != nil {
			return err
		}
		if found {
			want, err := e.Digest()
			if err != nil {
				return err
			}
			if got != want {
				return fmt.Errorf("%w: audit digest mismatch", delegationaudit.ErrConflict)
			}
		}
	}
	for len(s.pending) > 0 {
		e := s.pending[0]
		got, found, err := s.audit.LookupDigest(e.EventID)
		if err != nil {
			return err
		}
		if found {
			want, err := e.Digest()
			if err != nil {
				return err
			}
			if got != want {
				return fmt.Errorf("%w: audit digest mismatch", delegationaudit.ErrConflict)
			}
			if err := s.audit.SyncCheckpoint(); err != nil {
				return err
			}
		} else if _, err := s.audit.Append(*e); err != nil {
			return err
		}
		s.pending = s.pending[1:]
	}
	s.pending = nil
	return nil
}

func (s *Store) appendRecord(r Record) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return err
	}
	if _, err := decodeRecord(bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})); err != nil {
		return fmt.Errorf("%w: record is not replayable", ErrInvalid)
	}
	return s.appendLine(buf.Bytes())
}

func (s *journalState) appendLine(line []byte) error {
	var err error
	if faultAppendLineWrite != nil {
		if ferr := faultAppendLineWrite(s.name); ferr != nil {
			err = ferr
		}
	}
	if err == nil {
		_, err = s.file.WriteAt(line, s.end)
		if err == nil {
			err = fsutil.SyncFile(s.file)
		}
	}
	if err != nil {
		var rollbackErr error
		if faultAppendLineTruncate != nil {
			if ferr := faultAppendLineTruncate(s.name); ferr != nil {
				rollbackErr = ferr
			}
		}
		if rollbackErr == nil {
			rollbackErr = s.file.Truncate(s.end)
		}
		if rollbackErr != nil {
			s.broken = fmt.Errorf("%s journal needs reopen: %w", s.name, errors.Join(err, rollbackErr))
			return s.broken
		}
		return err
	}
	s.seq++
	s.prefix.Write(line)
	s.end += int64(len(line))
	s.size = s.end
	return nil
}
