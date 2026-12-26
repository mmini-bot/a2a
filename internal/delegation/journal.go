package delegation

// The ledger's journal (batch nineteen, items 3 and 5).
//
// The documents under state/delegation/grants and .../records are named by the
// hash of their own signed bytes, so a document cannot be altered without
// changing its name. What they cannot say is ORDER, and what a disk cannot say
// on its own is whether the tail of the log is missing. This journal is the
// order: one line per committed document, each carrying the hash of the line
// before it, and a head file that records how many lines there should be and
// what the last one hashes to.
//
// Three failures are therefore distinguishable, which is the point of the head
// file:
//
//   - intact: every line verifies, its prev is the previous line's hash, and
//     the head, if present, matches the entry it counts. It may lag the tip.
//   - truncated: the journal holds fewer lines than the head names. The tail is
//     missing; that is not a legitimate end of file, and the ledger refuses to
//     append until an operator has looked.
//   - broken: a line's own hash does not verify, or its prev is not the line
//     before it. An entry was altered, removed from the middle, or reordered.
//
// A partial last line never committed. Inspection ignores it and a writer
// cuts the file back to the last committed newline.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

const (
	journalFile = "ledger.log"
	journalHead = "ledger.head.json"

	// JournalGrant and JournalRecord are the two kinds of committed entry.
	JournalGrant  = "grant"
	JournalRecord = "delegation"
)

// JournalEntry is one committed line of the ledger journal.
type JournalEntry struct {
	Seq       uint64 `json:"seq"`
	Prev      string `json:"prev"`
	Kind      string `json:"kind"`
	ID        string `json:"id"`
	At        string `json:"at"`
	RosterSeq uint64 `json:"roster_seq,omitempty"`
	Hash      string `json:"hash"`
}

// journalBody is the part of an entry its hash covers; the hash does not cover
// itself, and the field names are the ones written to disk.
type journalBody struct {
	Seq       uint64 `json:"seq"`
	Prev      string `json:"prev"`
	Kind      string `json:"kind"`
	ID        string `json:"id"`
	At        string `json:"at"`
	RosterSeq uint64 `json:"roster_seq,omitempty"`
}

func (e JournalEntry) body() journalBody {
	return journalBody{Seq: e.Seq, Prev: e.Prev, Kind: e.Kind, ID: e.ID, At: e.At, RosterSeq: e.RosterSeq}
}

func (e JournalEntry) digest() (string, error) {
	c, err := jcs.Marshal(e.body())
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(c)
	return "sha256:" + hex.EncodeToString(h[:]), nil
}

type journalHeadFile struct {
	Entries uint64 `json:"entries"`
	Tip     string `json:"tip"`
	At      string `json:"at"`
}

// JournalReport describes the verified journal position (Entries and Tip)
// and the checkpoint (Head and HeadTip). InspectJournal reports the checkpoint
// as read from disk, even when it lags the verified position.
type JournalReport struct {
	Entries uint64 `json:"entries"`
	Head    uint64 `json:"head_entries"`
	Tip     string `json:"tip,omitempty"`
	HeadTip string `json:"head_tip,omitempty"`
	Intact  bool   `json:"intact"`
	// Truncated means the head names more entries than the journal holds: the
	// tail is missing, which is not a legitimate end of file.
	Truncated bool `json:"truncated,omitempty"`
	// Broken means an entry's own hash or its prev link does not verify, or
	// a committed document is missing, unreadable or fails its hash check.
	Broken bool `json:"broken,omitempty"`
	// UncommittedTail means a partial last line was found. Only a writer removes it.
	UncommittedTail bool `json:"uncommitted_tail,omitempty"`
	// Problem is one sentence naming what is wrong, empty when intact.
	Problem string `json:"problem,omitempty"`
	// Missing names entry ids whose document the ledger does not hold (only
	// InspectJournal fills this: the writer knows what it wrote).
	Missing []string `json:"missing,omitempty"`
	// Unreadable lists committed entries whose files could not be read or
	// whose directory could not be listed.
	Unreadable []string `json:"unreadable,omitempty"`
	// Mismatched lists committed entries whose documents cannot be
	// canonicalised or whose canonical hash differs from the entry ID.
	Mismatched []string `json:"mismatched,omitempty"`
	// Uncommitted names documents found on disk that the journal never
	// committed. They are not authority and the ledger does not load them;
	// this list is how a stray file is reported rather than silently believed
	// (batch twenty, item 1).
	Uncommitted []string `json:"uncommitted,omitempty"`
	// Sequence is the committed entries themselves, oldest first: what an
	// operator reads to see the order the chain proves.
	Sequence []JournalEntry `json:"sequence,omitempty"`
}

// Journal is the append-only order of the ledger's documents.
type Journal struct {
	dir      string
	path     string
	headPath string

	mu      sync.Mutex
	entries []JournalEntry
	head    uint64
	headTip string
	// stuck is set when the journal cannot be appended to: truncated, broken,
	// or unreadable. It is sticky for the life of the process: a ledger that
	// has lost its tail must not paper over the hole by writing after it.
	stuck       string
	truncated   bool
	broken      bool
	uncommitted bool
	// size is the length of the journal file this writer last committed at.
	// A file that is shorter or longer than that was changed underneath the
	// writer, and appending after it would bury the change.
	size int64
}

func journalPaths(dir string) (string, string) {
	return filepath.Join(dir, journalFile), filepath.Join(dir, journalHead)
}

type journalMode int

const (
	journalWriter     journalMode = iota
	journalReader                 // OpenReadOnly leaves partial lines but advances a verified lagging head.
	journalInspection             // Inspection leaves both files untouched.
)

// openJournal loads the journal under dir. It creates nothing: a directory with
// no journal is a new ledger, and the file is created by the first append.
func openJournal(dir string, mode journalMode) (*Journal, error) {
	j := &Journal{dir: dir}
	j.path, j.headPath = journalPaths(dir)
	if err := j.load(mode); err != nil {
		return nil, err
	}
	return j, nil
}

// load checks the head and journal. Only a writer drops a partial last line.
func (j *Journal) load(mode journalMode) error {
	var head journalHeadFile
	headKnown := false
	if b, err := os.ReadFile(j.headPath); err == nil {
		if err := jcs.Unmarshal(b, &head); err != nil {
			j.stuck = fmt.Sprintf("the journal head cannot be read: %v", err)
			return nil
		}
		headKnown = true
		j.head, j.headTip = head.Entries, head.Tip
	} else if !os.IsNotExist(err) {
		return err
	}
	raw, err := os.ReadFile(j.path)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		if headKnown && j.head > 0 {
			j.stuck = fmt.Sprintf("the journal is missing but its head records %d entries: the ledger is truncated", j.head)
			j.truncated = true
		}
		return nil
	}
	off := 0
	for off < len(raw) {
		nl := indexByte(raw[off:], '\n')
		if nl < 0 {
			// A partial last line: an append that never committed. Drop it and
			// say so. Nothing is lost: the head was not advanced for it either.
			// A reader leaves it where it is and reports it.
			if mode != journalWriter {
				j.uncommitted = true
				break
			}
			if err := os.Truncate(j.path, int64(off)); err != nil {
				j.stuck = fmt.Sprintf("an uncommitted final line could not be dropped: %v", err)
				return nil
			}
			j.uncommitted = true
			break
		}
		line := raw[off : off+nl]
		off += nl + 1
		var e JournalEntry
		if err := jcs.Unmarshal(line, &e); err != nil {
			j.stuck = fmt.Sprintf("entry %d does not parse: %v", len(j.entries)+1, err)
			j.broken = true
			break
		}
		d, err := e.digest()
		if err != nil {
			j.stuck = fmt.Sprintf("entry %d cannot be hashed: %v", e.Seq, err)
			j.broken = true
			break
		}
		if d != e.Hash {
			j.stuck = fmt.Sprintf("entry %d (%s) does not verify: it hashes to %s, the line claims %s", e.Seq, e.ID, d, e.Hash)
			j.broken = true
			break
		}
		want := uint64(len(j.entries)) + 1
		if e.Seq != want {
			j.stuck = fmt.Sprintf("entry %d carries sequence %d: an entry is missing or reordered", want, e.Seq)
			j.broken = true
			break
		}
		prev := ""
		if len(j.entries) > 0 {
			prev = j.entries[len(j.entries)-1].Hash
		}
		if e.Prev != prev {
			j.stuck = fmt.Sprintf("entry %d (%s) does not continue the entry before it: its prev is %s, the entry before it hashes to %s",
				e.Seq, e.ID, shortHash(e.Prev), shortHash(prev))
			j.broken = true
			break
		}
		j.entries = append(j.entries, e)
	}
	if j.broken || j.stuck != "" {
		return nil
	}
	if fi, err := os.Stat(j.path); err == nil {
		j.size = fi.Size()
	}
	if headKnown {
		switch {
		case j.head > uint64(len(j.entries)):
			j.stuck = fmt.Sprintf("the ledger is truncated: the head records %d entries (tip %s), the journal holds %d (tip %s)",
				j.head, shortHash(j.headTip), len(j.entries), shortHash(j.tipValue()))
			j.truncated = true
		case j.head < uint64(len(j.entries)):
			// The lines landed but the head write did not: the line is the
			// commit, so the head is brought up to date - but only when the
			// head's checkpoint names the entry it counts. A head whose tip is
			// some other hash is not a stale head: it is a record of a
			// different history, and advancing it would lose the checkpoint
			// that proves it (batch twenty, item 9).
			expected := ""
			if j.head > 0 {
				expected = j.entries[j.head-1].Hash
			}
			if j.headTip != expected {
				j.stuck = fmt.Sprintf("the ledger head records %d entries with tip %s, but entry %d of the journal hashes to %s: the head's checkpoint is not this journal's",
					j.head, shortHash(j.headTip), j.head, shortHash(expected))
				j.broken = true
				return nil
			}
			if mode == journalInspection {
				return nil
			}
			if err := j.writeHead(); err != nil {
				j.stuck = fmt.Sprintf("the journal head could not be brought up to date: %v", err)
			}
		case j.headTip != j.tipValue():
			j.stuck = fmt.Sprintf("the ledger is broken: the head and the journal both name %d entries but disagree on the tip (%s, %s)",
				j.head, shortHash(j.headTip), shortHash(j.tipValue()))
			j.broken = true
		}
	}
	return nil
}

func indexByte(b []byte, c byte) int {
	for i := range b {
		if b[i] == c {
			return i
		}
	}
	return -1
}

func shortHash(h string) string {
	if h == "" {
		return "(none)"
	}
	if len(h) > 20 {
		return h[:20] + "..."
	}
	return h
}

func (j *Journal) tipValue() string {
	if len(j.entries) == 0 {
		return ""
	}
	return j.entries[len(j.entries)-1].Hash
}

// Position returns the number of committed entries and the tip hash: the place
// in the ledger a decision was checked against. It is how a refusal names where
// it was decided, so a later reader can reconstruct it.
func (j *Journal) Position() (uint64, string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return uint64(len(j.entries)), j.tipValue()
}

// Writable returns the reason the journal cannot be appended to, or nil.
func (j *Journal) Writable() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.stuck != "" {
		return errors.New(j.stuck)
	}
	// A file that changed underneath this writer is not extended: the next
	// entry would be written after a hole the writer cannot see.
	if fi, err := os.Stat(j.path); err == nil {
		if fi.Size() != j.size {
			j.stuck = fmt.Sprintf("the journal was changed underneath this ledger: it is %d bytes and this writer last committed at %d", fi.Size(), j.size)
			return errors.New(j.stuck)
		}
	} else if j.size > 0 {
		j.stuck = "the journal file has disappeared"
		return errors.New(j.stuck)
	}
	return nil
}

// Append commits one entry and returns its position, or -1 when nothing was
// appended. A head that cannot be rewritten is reported with the position the
// entry was committed at: the line is the commit, and the next open repairs the
// head.
func (j *Journal) Append(kind, id string, rosterSeq uint64) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.stuck != "" {
		return -1, errors.New(j.stuck)
	}
	// A journal that changed underneath this writer (a truncated tail, a copied
	// file, a deleted one) is not extended: the next entry would be written
	// after a hole the writer cannot see.
	if fi, err := os.Stat(j.path); err == nil {
		if fi.Size() != j.size {
			j.stuck = fmt.Sprintf("the journal was changed underneath this ledger: it is %d bytes and this writer last committed at %d", fi.Size(), j.size)
			return -1, errors.New(j.stuck)
		}
	} else if j.size > 0 {
		j.stuck = "the journal file has disappeared"
		return -1, errors.New(j.stuck)
	}
	e := JournalEntry{Seq: uint64(len(j.entries)) + 1, Prev: j.tipValue(), Kind: kind, ID: id,
		At: ids.Now(), RosterSeq: rosterSeq}
	d, err := e.digest()
	if err != nil {
		return -1, err
	}
	e.Hash = d
	line, err := jcs.Marshal(e)
	if err != nil {
		return -1, err
	}
	if err := os.MkdirAll(j.dir, 0o700); err != nil {
		return -1, err
	}
	f, err := os.OpenFile(j.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return -1, err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return -1, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return -1, err
	}
	if err := f.Close(); err != nil {
		return -1, err
	}
	if fi, err := os.Stat(j.path); err == nil {
		j.size = fi.Size()
	}
	j.entries = append(j.entries, e)
	if err := j.writeHead(); err != nil {
		return len(j.entries) - 1, fmt.Errorf("the entry is committed but the journal head could not be written: %w", err)
	}
	return len(j.entries) - 1, nil
}

func (j *Journal) writeHead() error {
	h := journalHeadFile{Entries: uint64(len(j.entries)), Tip: j.tipValue(), At: ids.Now()}
	if _, err := fsutil.WriteJSONAtomic(j.headPath, h, 0o600); err != nil {
		return err
	}
	j.head, j.headTip = h.Entries, h.Tip
	return nil
}

// Report describes the journal as this process sees it.
func (j *Journal) Report() JournalReport {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.reportLocked()
}

func (j *Journal) reportLocked() JournalReport {
	r := JournalReport{Entries: uint64(len(j.entries)), Head: j.head, Tip: j.tipValue(), HeadTip: j.headTip,
		Truncated: j.truncated, Broken: j.broken, UncommittedTail: j.uncommitted}
	if j.stuck != "" {
		r.Problem = j.stuck
		return r
	}
	r.Intact = true
	return r
}

// Sentence is the one line an operator reads: intact, or what is wrong.
func (r JournalReport) Sentence() string {
	stray := ""
	if len(r.Uncommitted) > 0 {
		stray = fmt.Sprintf(" (%d stray document%s on disk, not named by the journal, conferring no authority: %s)",
			len(r.Uncommitted), plural(len(r.Uncommitted), "", "s"), strings.Join(r.Uncommitted, ", "))
	}
	switch {
	case r.Intact && r.UncommittedTail:
		return fmt.Sprintf("ledger intact: %d entries, tip %s (an interrupted append was ignored because it never committed)%s",
			r.Entries, shortHash(r.Tip), stray)
	case r.Intact:
		return fmt.Sprintf("ledger intact: %d entries, tip %s%s", r.Entries, shortHash(r.Tip), stray)
	default:
		return "ledger DOES NOT VERIFY: " + r.Problem + stray
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// InspectJournal verifies the journal and the canonical hash of each committed
// document without repairing files or loading documents as authority.
func InspectJournal(dir string) (*JournalReport, error) {
	j, err := openJournal(dir, journalInspection)
	if err != nil {
		return nil, err
	}
	r := j.Report()
	r.Sequence = j.Entries()
	r.checkJournalDocs(dir)
	return &r, nil
}

func (r *JournalReport) checkJournalDocs(dir string) {
	unlistable := r.scanDocumentDirs(dir)
	for _, e := range r.Sequence {
		sub := "grants"
		if e.Kind == JournalRecord {
			sub = "records"
		}
		name := strings.TrimPrefix(e.ID, "sha256:") + ".json"
		entry := func() string { return fmt.Sprintf("entry %d (%s)", e.Seq, e.ID) }
		// A journal ID must name a single file in the kind's directory.
		if !filepath.IsLocal(name) || filepath.Base(name) != name {
			r.Mismatched = append(r.Mismatched, entry())
			continue
		}
		// loadCommitted requires directory enumeration even when the file
		// can be read by name through an execute-only directory.
		if unlistable[sub] {
			r.Unreadable = append(r.Unreadable, entry())
			continue
		}
		path := filepath.Join(dir, sub, name)
		info, err := os.Stat(path)
		if err == nil && !info.Mode().IsRegular() {
			// Do not block on a pipe or read a device as a document.
			r.Unreadable = append(r.Unreadable, entry())
			continue
		}
		var raw []byte
		if err == nil {
			raw, err = os.ReadFile(path)
		}
		switch {
		case os.IsNotExist(err):
			r.Missing = append(r.Missing, entry())
		case err != nil:
			r.Unreadable = append(r.Unreadable, entry())
		default:
			if id, err := idOf(raw); err != nil || id != e.ID {
				r.Mismatched = append(r.Mismatched, entry())
			}
		}
	}

	report := func(label string, entries []string) {
		if len(entries) == 0 {
			return
		}
		r.Intact = false
		r.Broken = true
		if r.Problem != "" {
			r.Problem += "; "
		}
		r.Problem += label + ": " + strings.Join(entries, ", ")
	}
	report("missing document", r.Missing)
	report("unreadable document", r.Unreadable)
	report("document hash mismatch", r.Mismatched)
}

// scanDocumentDirs records stray files and returns the directories that
// could not be listed. An absent directory yields missing documents instead.
func (r *JournalReport) scanDocumentDirs(dir string) map[string]bool {
	named := map[string]bool{}
	for _, e := range r.Sequence {
		named[e.ID] = true
	}
	unlistable := map[string]bool{}
	for _, sub := range []string{"grants", "records"} {
		ents, err := os.ReadDir(filepath.Join(dir, sub))
		if err != nil {
			unlistable[sub] = !os.IsNotExist(err)
			continue
		}
		for _, e := range ents {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			id := idFromFile(e.Name())
			if !named[id] {
				r.Uncommitted = append(r.Uncommitted, fmt.Sprintf("%s/%s", sub, e.Name()))
			}
		}
	}
	sort.Strings(r.Uncommitted)
	return unlistable
}

// Entries copies the committed entries, oldest first, for a reader that wants
// to print them.
func (j *Journal) Entries() []JournalEntry {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make([]JournalEntry, len(j.entries))
	copy(out, j.entries)
	return out
}
