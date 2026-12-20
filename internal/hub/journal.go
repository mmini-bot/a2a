package hub

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

// On platforms that cannot sync a directory, a mailbox file's rename may be
// undone by a crash. An append-only journal, flushed before Put/Ack/Sweep
// returns, makes deposits and deletions durable and is replayed on Open.
const journalName = "journal.jsonl"

// JournalCompactBytes is the size at which the mailbox journal is atomically
// rewritten from its live records. It is deliberately small enough to bound
// growth while keeping compaction rare.
const JournalCompactBytes int64 = 4 << 20

type journalEntry struct {
	Op     string          `json:"op"` // put | delete
	From   string          `json:"from,omitempty"`
	To     string          `json:"to,omitempty"`
	MsgID  string          `json:"msg_id,omitempty"`
	Record json.RawMessage `json:"record,omitempty"`
}

type mailboxJournal struct {
	mu        sync.Mutex
	f         *os.File
	recs      map[string]record
	deleted   map[string]bool
	compactAt int64
}

func journalOn() bool {
	return fsutil.PlatformDurability() == fsutil.DurabilityJournalOnly
}

func journalKey(from, to, id string) string {
	return from + "\n" + to + "\n" + id
}

func openMailboxJournal(dir string) (*mailboxJournal, error) {
	if !journalOn() {
		return nil, nil
	}
	path := filepath.Join(dir, journalName)
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	j := &mailboxJournal{
		recs:      map[string]record{},
		deleted:   map[string]bool{},
		compactAt: JournalCompactBytes,
	}
	valid := 0
	for len(data) > 0 {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			// A final line without a newline is a torn append; discard it.
			break
		}
		line := bytes.TrimSpace(data[:i])
		lineEnd := valid + i + 1
		if len(line) > 0 {
			var e journalEntry
			if err := json.Unmarshal(line, &e); err != nil {
				break
			}
			switch e.Op {
			case "put":
				r, ok := decodeRecord(e.Record)
				if !ok {
					// Keep replaying later valid records; a corrupt record
					// cannot become an authority for arbitrary bytes.
					break
				}
				key := journalKey(r.From, r.To, r.MsgID)
				j.recs[key] = r
				delete(j.deleted, key)
			case "delete":
				key := journalKey(e.From, e.To, e.MsgID)
				delete(j.recs, key)
				j.deleted[key] = true
			}
		}
		valid = lineEnd
		data = data[i+1:]
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err == nil && fi.Size() > int64(valid) {
		if err := f.Truncate(int64(valid)); err != nil {
			f.Close()
			return nil, err
		}
	}
	if _, err := f.Seek(0, 2); err != nil {
		f.Close()
		return nil, err
	}
	j.f = f
	return j, nil
}

func (j *mailboxJournal) close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.f == nil {
		return nil
	}
	err := j.f.Close()
	j.f = nil
	return err
}

func (j *mailboxJournal) appendLocked(e journalEntry) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if _, err := j.f.Write(b); err != nil {
		return err
	}
	return fsutil.SyncFile(j.f)
}

func (j *mailboxJournal) put(r record) error {
	c := r
	c.EnvelopeB64 = base64.StdEncoding.EncodeToString(r.Envelope)
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.appendLocked(journalEntry{Op: "put", From: r.From, To: r.To, MsgID: r.MsgID, Record: raw}); err != nil {
		return fmt.Errorf("hub journal put %s: %w", r.MsgID, err)
	}
	key := journalKey(r.From, r.To, r.MsgID)
	j.recs[key] = r
	delete(j.deleted, key)
	if err := j.maybeCompactLocked(); err != nil {
		// The append is already durable in the old journal; an atomic
		// rewrite failure must not turn a successful deposit into an error.
		_ = err
	}
	return nil
}

func (j *mailboxJournal) del(r record) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.appendLocked(journalEntry{Op: "delete", From: r.From, To: r.To, MsgID: r.MsgID}); err != nil {
		return fmt.Errorf("hub journal delete %s: %w", r.MsgID, err)
	}
	key := journalKey(r.From, r.To, r.MsgID)
	delete(j.recs, key)
	j.deleted[key] = true
	if err := j.maybeCompactLocked(); err != nil {
		_ = err
	}
	return nil
}

// maybeCompactLocked rewrites the journal from the current live records and
// delete tombstones once it reaches compactAt. Caller holds j.mu.
func (j *mailboxJournal) maybeCompactLocked() error {
	if j.f == nil {
		return nil
	}
	at := j.compactAt
	if at <= 0 {
		at = JournalCompactBytes
	}
	fi, err := j.f.Stat()
	if err != nil || fi.Size() < at {
		return err
	}
	return j.compactLocked()
}

// compactLocked writes the live state to a synced temporary file and replaces
// journal.jsonl atomically. A crash leaves either the old journal or the new
// one, both of which replay to the same live records.
func (j *mailboxJournal) compactLocked() error {
	path := filepath.Join(filepath.Dir(j.f.Name()), journalName)
	var buf bytes.Buffer
	keys := make([]string, 0, len(j.recs))
	for k := range j.recs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		r := j.recs[k]
		c := r
		c.EnvelopeB64 = base64.StdEncoding.EncodeToString(r.Envelope)
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		line, err := json.Marshal(journalEntry{Op: "put", From: r.From, To: r.To, MsgID: r.MsgID, Record: raw})
		if err != nil {
			return err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	dkeys := make([]string, 0, len(j.deleted))
	for k := range j.deleted {
		dkeys = append(dkeys, k)
	}
	sort.Strings(dkeys)
	for _, k := range dkeys {
		parts := strings.SplitN(k, "\n", 3)
		if len(parts) != 3 {
			continue
		}
		line, err := json.Marshal(journalEntry{Op: "delete", From: parts[0], To: parts[1], MsgID: parts[2]})
		if err != nil {
			return err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	if err := j.f.Close(); err != nil {
		return err
	}
	j.f = nil
	if _, err := fsutil.WriteFileAtomic(path, buf.Bytes(), 0o600); err != nil {
		// Reopen the old journal so later appends can continue.
		f, oerr := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if oerr == nil {
			j.f = f
		}
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	j.f = f
	return nil
}
