// Windows durability: a per-peer append-only journal that is the authority for
// the records a crash must not lose, with the JSON row as a rebuildable view.
//
// Why: Windows has no call that flushes a directory (see
// internal/fsutil/syncdir_windows.go), so WriteFileAtomic cannot prove that an
// inbox row's rename survives a crash. A file opened for append and flushed
// with FlushFileBuffers can be proven durable, so on Windows the acceptance,
// its idempotency claim and the receipt this node owes are appended to
// state/journal/<peer>.jsonl first, one JSON record per line, and only then
// written as a row. A failed append refuses the acceptance exactly as a failed
// row write does today: the sender is told to retry and nothing is recorded.
//
// On Unix nothing here runs: the row write already carries the full guarantee,
// so the journal is never created (SPEC 5).

package store

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/fsutil"
)

// The value of the durability field an operator sees (SPEC 5, write durability).
const (
	// DurabilityFull: the record's file is renamed into place and its
	// directory is synced, so the write is proven durable.
	DurabilityFull = "full"
	// DurabilityJournalOnly: the record is durable once it is in the per-peer
	// journal and that append is flushed; the JSON row is a view that is
	// rebuilt from the journal at start-up.
	DurabilityJournalOnly = "journal-only"
)

// Journal record kinds. Both carry a whole row: the journal is an ordered log
// of row versions, so replaying it in order yields the row as of the last
// journaled change. A bare receipt record has no row to point at, so it is not
// a kind of its own.
const (
	journalAccept = "accept" // committed by InboxTx.Put
	journalUpdate = "update" // an update that sets or clears the receipt owed
)

// journalRecord is one line of a per-peer journal file.
type journalRecord struct {
	T     string    `json:"t"`
	At    string    `json:"at"`
	From  string    `json:"from"`
	MsgID string    `json:"msg_id"`
	Row   *InRecord `json:"row"`
}

// journal is the append-only log of one data directory, one file per peer.
type journal struct {
	dir   string
	mu    sync.Mutex
	files map[string]*os.File
}

func newJournal(dir string) (*journal, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &journal{dir: dir, files: map[string]*os.File{}}, nil
}

func (j *journal) path(peer string) string {
	return filepath.Join(j.dir, safe(peer)+".jsonl")
}

// append writes one record as one line and flushes it before returning. The
// flush is FlushFileBuffers on Windows, the call that makes the record survive
// a crash; an error means the record is not durable and the caller must not
// acknowledge anything. The file handle is kept open for the life of the
// store: a handle's own existence is the only thing an append needs.
func (j *journal) append(rec *journalRecord) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	j.mu.Lock()
	defer j.mu.Unlock()
	f, ok := j.files[rec.From]
	if !ok {
		if err := os.MkdirAll(j.dir, 0o700); err != nil {
			return err
		}
		f, err = os.OpenFile(j.path(rec.From), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		j.files[rec.From] = f
	}
	if _, err := f.Write(b); err != nil {
		return err
	}
	return fsutil.SyncFile(f)
}

// load replays every journal file in peer-name order. A line that does not
// decode - a crash between the write and its flush, or between two writes -
// ends that file's replay with a warning: it is the tail, and everything
// recorded before it is still good. Startup never aborts over it.
func (s *Store) loadJournal() error {
	entries, err := os.ReadDir(s.jr.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".jsonl") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		b, err := os.ReadFile(filepath.Join(s.jr.dir, name))
		if err != nil {
			return err
		}
		lines := bytes.Split(b, []byte("\n"))
		for i, ln := range lines {
			if len(bytes.TrimSpace(ln)) == 0 {
				continue
			}
			var rec journalRecord
			if err := json.Unmarshal(ln, &rec); err != nil {
				tail := i == len(lines)-1
				if tail {
					s.warn(fmt.Sprintf("journal %s: the last line is incomplete or unreadable (%v); it was discarded, and the records before it are used", name, err))
				} else {
					s.warn(fmt.Sprintf("journal %s line %d is unreadable (%v); it and the records after it were discarded", name, i+1, err))
				}
				break
			}
			s.replayJournalRecord(&rec, name)
		}
	}
	return nil
}

// replayJournalRecord merges one journaled row version into the store. The
// journal owns exactly what it was written for: the row's existence, its
// idempotency claim, its accepted answer and the receipt it owes. A row file
// that exists is newer for everything else (state transitions are not
// journaled), so it is kept and only the authoritative fields are repaired.
func (s *Store) replayJournalRecord(rec *journalRecord, file string) {
	if rec.Row == nil || rec.From == "" || rec.MsgID == "" {
		s.warn(fmt.Sprintf("journal %s: a record without a row, a sender or a message id was discarded", file))
		return
	}
	r := rec.Row
	if !envelope.OrdinaryStored(r.Envelope, r.Kind) {
		s.warn(fmt.Sprintf("journal %s: skipped unsafe envelope", file))
		return
	}
	// An inbox row past its retention is one Purge has removed (or will
	// remove); replaying it would resurrect a row the store let go. Its
	// idempotency claim still outlives it, as Purge's retained record does,
	// so the claim stays indexed and the 30-day window is not shortened.
	if !r.Deadline.IsZero() && time.Now().After(r.Deadline.Add(inboxKeep)) {
		if r.Claim != nil && r.Claim.Key != "" {
			c := *r.Claim
			s.idem[r.From+"/"+c.Key] = &IdemRecord{From: r.From, Key: c.Key, MsgID: r.MsgID,
				At: c.At, Outcome: c.Outcome, Detail: c.Detail, Retained: true}
		}
		return
	}
	key := r.From + "/" + r.MsgID
	s.journaled[key] = true
	cur, ok := s.in[key]
	if !ok {
		s.in[key] = cloneIn(r)
		return
	}
	if !envelope.OrdinaryStored(cur.Envelope, cur.Kind) {
		s.warn(fmt.Sprintf("journal %s: skipped repair of unsafe row", file))
		return
	}
	if cur.Claim == nil && r.Claim != nil {
		c := *r.Claim
		cur.Claim = &c
	}
	if cur.Answer.Status != AnswerAccepted && r.Answer.Status == AnswerAccepted {
		cur.Answer = r.Answer
	}
	if len(cur.PendingReceipt) == 0 && len(r.PendingReceipt) > 0 {
		cur.PendingReceipt = append(json.RawMessage(nil), r.PendingReceipt...)
	}
	if len(cur.PendingOutcome) == 0 && len(r.PendingOutcome) > 0 {
		cur.PendingOutcome = append(json.RawMessage(nil), r.PendingOutcome...)
	}
}

// Durability is the guarantee this store's records have, as an operator sees
// it (SPEC 5): "full" on a store whose keeps the current Unix guarantee,
// "journal-only" on one that rests on the per-peer journal.
func (s *Store) Durability() string {
	if s.jr != nil {
		return DurabilityJournalOnly
	}
	return DurabilityFull
}

// Warnings returns the journal problems this run found, one line each: a torn
// tail that was discarded, a record that could not be replayed. They are for
// the daemon to log at start-up; the files are kept as they are.
func (s *Store) Warnings() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.warnings...)
}

func (s *Store) warn(msg string) { s.warnings = append(s.warnings, msg) }

// journalFor returns the log to write to, or nil when this store does not use
// one. The daemon never writes through a read-only store.
func (s *Store) journalFor() *journal {
	if s.readOnly {
		return nil
	}
	return s.jr
}

// journalOn reports whether this store's records rest on the journal: exactly
// when the platform cannot sync a directory, which is the same question
// PlatformDurability answers. Asking fsutil rather than runtime.GOOS keeps the
// two from drifting, and lets a host that can sync a directory test the
// journaled path through the same seam the durability is tested with.
func journalOn() bool { return fsutil.PlatformDurability() == fsutil.DurabilityJournalOnly }

// reportRowsOutsideTheJournal says once how many inbox rows on disk the journal
// does not know. They were written before the journal existed (or by a path
// that does not journal); they are kept, because dropping them could lose the
// only copy of a message, but they are the one class of row whose durability
// still rests on the row file alone.
func (s *Store) reportRowsOutsideTheJournal() {
	var outside int
	for k := range s.in {
		if !s.journaled[k] {
			outside++
		}
	}
	if outside > 0 {
		s.warn(fmt.Sprintf("%d inbox row(s) on disk are not in the journal (written before it existed); they are kept and are as durable as their row files", outside))
	}
}
