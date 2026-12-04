// Package roster signs, carries and accepts the A2A roster (SPEC 2).
// The cluster roster on the Captain is the single source of truth; this
// package never authors fleet data of its own.
package roster

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"a2a/internal/envelope"
	"a2a/internal/fsutil"
	"a2a/internal/ids"
	"a2a/internal/jcs"
	"a2a/internal/notimpl"
)

// ErrFork is the hard stop: two rosters with the same seq and different content.
var ErrFork = errors.New("ROSTER_FORK: same seq, different content")

// ErrNotDurable means the version is in effect and will be loaded after a
// restart, but the store could not prove that the change reached the disk, so
// a crash now may bring back the previous version. Install returns it with
// true, and InstallSegment with the count it installed: the change happened,
// it is just not proven durable.
var ErrNotDurable = errors.New("roster installed, but not proven durable: a crash now may bring back the previous version")

// Node is one node entry, mapped from the cluster roster.
type Node struct {
	ID       string   `json:"id"`
	Role     string   `json:"role,omitempty"`
	OS       string   `json:"os,omitempty"`
	SignKey  string   `json:"sign_key"`
	EncKey   string   `json:"enc_key"`
	TLSSPKI  string   `json:"tls_spki"`
	Listen   []string `json:"listen"`
	Observer []string `json:"observers,omitempty"`
}

// Failover is present only on rosters the Mate signed while the Captain was unavailable.
type Failover struct {
	SignedOn        string `json:"signed_on"`
	CaptainLastSeen string `json:"captain_last_seen"`
	Reason          string `json:"reason"`
}

// Roster is the signed A2A roster.
type Roster struct {
	Schema   int       `json:"schema"`
	Seq      uint64    `json:"seq"`
	Prev     string    `json:"prev"`
	IssuedAt string    `json:"issued_at"`
	Nodes    []Node    `json:"nodes"`
	Failover *Failover `json:"failover,omitempty"`
	Sig      string    `json:"sig"`
}

// Lookup returns the node entry with the given id.
func (r *Roster) Lookup(id string) (*Node, bool) {
	for i := range r.Nodes {
		if r.Nodes[i].ID == id {
			return &r.Nodes[i], true
		}
	}
	return nil, false
}

// Derive maps the cluster roster file to an unsigned A2A roster. Blocked on
// SPEC open item 1 (cluster roster format).
func Derive(clusterRosterPath string) (*Roster, error) { return nil, notimpl.ErrNotImplemented }

// Hash is the sha256 of the canonical signed document; it is what `prev` names.
func Hash(raw []byte) (string, error) {
	c, err := jcs.Transform(raw)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(c)
	return "sha256:" + hex.EncodeToString(h[:]), nil
}

// Sign sets seq, prev and issued_at and signs with the coordinator key.
// prevRaw is the signed roster being superseded (nil for the first version).
func Sign(r *Roster, sk ed25519.PrivateKey, prevRaw []byte, failover *Failover) ([]byte, error) {
	r.Schema = 1
	r.Seq = 1
	r.Prev = ""
	if prevRaw != nil {
		p, err := Parse(prevRaw)
		if err != nil {
			return nil, err
		}
		if r.Prev, err = Hash(prevRaw); err != nil {
			return nil, err
		}
		r.Seq = p.Seq + 1
	}
	r.Failover = failover
	r.IssuedAt = ids.Now()
	sort.Slice(r.Nodes, func(i, j int) bool { return r.Nodes[i].ID < r.Nodes[j].ID })
	for i := range r.Nodes {
		if r.Nodes[i].Listen == nil {
			r.Nodes[i].Listen = []string{}
		}
	}
	if err := CheckEndpoints(r); err != nil {
		return nil, err // never sign what every verifier will refuse
	}
	r.Sig = ""
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	c, err := envelope.CanonicalRaw(raw)
	if err != nil {
		return nil, err
	}
	r.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(sk, c))
	return json.MarshalIndent(r, "", "  ")
}

// Parse decodes a roster without verifying it.
func Parse(raw []byte) (*Roster, error) {
	var r Roster
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// ValidateEndpoint is the rule for a listen address in a roster: an absolute
// https origin. The scheme must be https (any letter case), the host must be
// present, and there must be no credentials, no fragment and no query. Only
// https is protected by the SPKI pin, and the signed request and its body go
// wherever the address says.
func ValidateEndpoint(s string) error {
	if s == "" || strings.TrimSpace(s) != s {
		return errors.New("empty, or with spaces around it")
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("not a valid URL (%v)", err)
	}
	switch {
	case !strings.EqualFold(u.Scheme, "https"):
		return fmt.Errorf("the scheme is %q, it must be https", u.Scheme)
	case u.Hostname() == "":
		return errors.New("no host")
	case u.User != nil:
		return errors.New("credentials in the address")
	case u.Fragment != "" || strings.Contains(s, "#"):
		return errors.New("a fragment in the address")
	case u.RawQuery != "" || u.ForceQuery:
		return errors.New("a query in the address")
	}
	return nil
}

// CheckEndpoints applies ValidateEndpoint to every listen address in r and
// names the first offender. Observers are not checked: they are not dialled by
// this code (nothing reads the field) and their format is not fixed.
func CheckEndpoints(r *Roster) error {
	for _, n := range r.Nodes {
		for _, l := range n.Listen {
			if err := ValidateEndpoint(l); err != nil {
				return fmt.Errorf("roster: node %q: listen address %q is not acceptable: %v", n.ID, l, err)
			}
		}
	}
	return nil
}

// Verify checks the coordinator signature and the endpoint rule. It is what a
// candidate roster must pass to become current.
func Verify(raw []byte, coord ed25519.PublicKey) (*Roster, error) {
	r, err := verifySignature(raw, coord)
	if err != nil {
		return nil, err
	}
	if err := CheckEndpoints(r); err != nil {
		return nil, err
	}
	return r, nil
}

// verifySignature checks only the coordinator signature. It is used for
// versions that are history (intermediate versions of a chain, and the
// current roster read back at start-up), which are never dialled by being
// merely present; a roster accepted before the endpoint rule existed must
// still load, so that a corrected one can be installed over it.
func verifySignature(raw []byte, coord ed25519.PublicKey) (*Roster, error) {
	r, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(r.Sig)
	if err != nil {
		return nil, errors.New("roster: bad signature encoding")
	}
	c, err := envelope.CanonicalRaw(raw)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(coord, c, sig) {
		return nil, errors.New("roster: not signed by the pinned coordinator key")
	}
	return r, nil
}

// ForkInfo is the persisted hard-stop record.
type ForkInfo struct {
	Seq    uint64   `json:"seq"`
	Hashes []string `json:"hashes"`
	Since  string   `json:"since"`
}

// Store is this node's accepted roster state under dataDir/roster.
type Store struct {
	dir   string
	coord ed25519.PublicKey
	mu    sync.Mutex
	cur   *Roster
	raw   []byte
	fork  *ForkInfo
}

// OpenStore loads roster/current.json (if any) and the fork record.
func OpenStore(dataDir string, coord ed25519.PublicKey) (*Store, error) {
	s := &Store{dir: filepath.Join(dataDir, "roster"), coord: coord}
	for _, d := range []string{"history", "incoming"} {
		if err := os.MkdirAll(filepath.Join(s.dir, d), 0o700); err != nil {
			return nil, err
		}
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, "current.json"))
	if err == nil {
		r, err := verifySignature(raw, coord)
		if err != nil {
			return nil, fmt.Errorf("roster/current.json: %w", err)
		}
		s.cur, s.raw = r, raw
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	var f ForkInfo
	if fsutil.ReadJSON(filepath.Join(s.dir, "fork.json"), &f) == nil {
		s.fork = &f
	}
	return s, nil
}

// Current returns the accepted roster (nil if none) and its raw bytes.
func (s *Store) Current() (*Roster, []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur, s.raw
}

// Seq returns the current seq (0 if none).
func (s *Store) Seq() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		return 0
	}
	return s.cur.Seq
}

// Fork returns the active fork record, if any.
func (s *Store) Fork() *ForkInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fork
}

func (s *Store) histPath(seq uint64) string {
	return filepath.Join(s.dir, "history", fmt.Sprintf("%06d.json", seq))
}

// Get returns version seq from history, only if the store can authenticate it:
// signed by the pinned coordinator and chained by prev hash to the current
// roster (see VerifiedHistory). A file in the history directory proves nothing
// by being there. For the current version it returns its history file, which
// must hold the same document as current.json.
func (s *Store) Get(seq uint64) ([]byte, error) {
	s.mu.Lock()
	cur, raw := s.cur, s.raw
	s.mu.Unlock()
	if cur == nil {
		return nil, errors.New("roster: no current roster")
	}
	if seq > cur.Seq {
		return nil, fmt.Errorf("roster seq %d is newer than the current roster (seq %d)", seq, cur.Seq)
	}
	if seq == cur.Seq {
		b, err := os.ReadFile(s.histPath(seq))
		if err != nil {
			return nil, err
		}
		if h, _ := Hash(b); h == "" || h != mustHash(raw) {
			return nil, fmt.Errorf("roster seq %d: the history file is not the current roster", seq)
		}
		return b, nil
	}
	versions, problems := s.walk(cur, raw, seq)
	for _, v := range versions {
		if v.Seq == seq {
			return v.Raw, nil
		}
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("roster seq %d is not authenticated history: %s", seq, problems[0].Reason)
	}
	return nil, fmt.Errorf("roster seq %d is not in this store's history", seq)
}

func mustHash(raw []byte) string {
	h, _ := Hash(raw)
	return h
}

// VerifiedVersion is one roster version the store authenticated.
type VerifiedVersion struct {
	Seq uint64
	Raw []byte
}

// HistoryProblem is a roster version, or a file in the history directory, that
// the store could not authenticate, with the reason in plain words.
type HistoryProblem struct {
	Seq    uint64 // 0 if the file name does not name a version
	File   string // the history file's name
	Reason string
}

// VerifiedHistory returns the roster versions the store can authenticate,
// newest first: the current roster, then each older version whose history
// file is signed by the pinned coordinator and whose hash is the prev of the
// version after it, walking back from current. The walk ends at the first
// version this store holds (one whose parent it never had, with nothing older
// on disk) or at the first problem. A problem - a version that is missing
// although older versions are on disk, unreadable, not signed by the
// coordinator, or not the parent the next version names - ends the walk:
// nothing below it is authenticated. Every such version, and every other file
// in the history directory that the walk did not authenticate, is returned as
// a problem saying why, so a broken chain is never silently cut short. The
// error is for a store with no current roster, or an unreadable directory.
func (s *Store) VerifiedHistory() ([]VerifiedVersion, []HistoryProblem, error) {
	s.mu.Lock()
	cur, raw := s.cur, s.raw
	s.mu.Unlock()
	if cur == nil {
		return nil, nil, errors.New("roster: no current roster")
	}
	versions, problems := s.walk(cur, raw, 0)
	entries, err := os.ReadDir(filepath.Join(s.dir, "history"))
	if err != nil {
		return nil, nil, err
	}
	onChain := map[uint64]bool{}
	for _, v := range versions {
		onChain[v.Seq] = true
	}
	reported := map[string]bool{}
	var breakAt uint64
	for _, p := range problems {
		reported[p.File] = true
		breakAt = p.Seq
	}
	for _, e := range entries {
		name := e.Name()
		if reported[name] || strings.HasPrefix(name, ".tmp-") {
			continue
		}
		var seq uint64
		if _, err := fmt.Sscanf(name, "%06d.json", &seq); err != nil || fmt.Sprintf("%06d.json", seq) != name {
			problems = append(problems, HistoryProblem{File: name,
				Reason: fmt.Sprintf("history file %s does not name a roster version; not used", name)})
			continue
		}
		if onChain[seq] {
			continue
		}
		reason := fmt.Sprintf("history file %s (seq %d) is not on the chain to the current roster; not used", name, seq)
		switch {
		case seq > cur.Seq:
			reason = fmt.Sprintf("history file %s (seq %d) is newer than the current roster (seq %d) and was never installed; not used",
				name, seq, cur.Seq)
		case breakAt != 0 && seq < breakAt:
			reason = fmt.Sprintf("history file %s (seq %d) lies below the break in the chain at seq %d; not used",
				name, seq, breakAt)
		}
		problems = append(problems, HistoryProblem{Seq: seq, File: name, Reason: reason})
	}
	return versions, problems, nil
}

// walk authenticates versions from current back to (and including) stopAt,
// or to the start of the chain if stopAt is 0, and returns them newest first
// with the problem that ended the walk, if any.
func (s *Store) walk(cur *Roster, raw []byte, stopAt uint64) ([]VerifiedVersion, []HistoryProblem) {
	versions := []VerifiedVersion{{Seq: cur.Seq, Raw: raw}}
	expect, seq := cur.Prev, cur.Seq
	for seq > 1 && expect != "" && seq-1 >= stopAt {
		seq--
		name := filepath.Base(s.histPath(seq))
		b, err := os.ReadFile(s.histPath(seq))
		if errors.Is(err, os.ErrNotExist) {
			if s.historyBelow(seq) {
				return versions, []HistoryProblem{{Seq: seq, File: name, Reason: fmt.Sprintf(
					"roster seq %d is missing from history although older versions are on disk; the chain to the current roster is broken there, and older versions are not used",
					seq)}}
			}
			return versions, nil // the first version this store ever held: nothing older to chain to
		}
		if err != nil {
			return versions, []HistoryProblem{{Seq: seq, File: name, Reason: fmt.Sprintf(
				"roster seq %d cannot be read (%v); older versions are not used", seq, err)}}
		}
		r, err := verifySignature(b, s.coord)
		if err != nil {
			return versions, []HistoryProblem{{Seq: seq, File: name, Reason: fmt.Sprintf(
				"roster seq %d is not signed by the pinned coordinator; it and older versions are not used", seq)}}
		}
		if h, _ := Hash(b); h != expect || r.Seq != seq {
			return versions, []HistoryProblem{{Seq: seq, File: name, Reason: fmt.Sprintf(
				"roster seq %d is not the parent that seq %d names; it and older versions are not used", seq, seq+1)}}
		}
		versions = append(versions, VerifiedVersion{Seq: seq, Raw: b})
		expect = r.Prev
	}
	return versions, nil
}

// historyBelow reports whether any history file names a version below seq.
func (s *Store) historyBelow(seq uint64) bool {
	entries, err := os.ReadDir(filepath.Join(s.dir, "history"))
	if err != nil {
		return false
	}
	for _, e := range entries {
		var n uint64
		if _, err := fmt.Sscanf(e.Name(), "%06d.json", &n); err == nil && n < seq {
			return true
		}
	}
	return false
}

// maxInstallAttempts bounds how often Install starts over because the current
// roster changed while it was fetching missing versions.
const maxInstallAttempts = 3

// ErrBaseMoved is returned by Install when the current roster changed under it
// on every one of maxInstallAttempts attempts. Nothing was published; the
// caller may offer the candidate again.
var ErrBaseMoved = errors.New("roster base kept changing while fetching")

// installPlan is what Install learned about the store under the lock.
type installPlan struct {
	done bool // the result is final: ok and err say what it is
	ok   bool
	err  error

	base    *Roster           // current roster the plan was made against
	fork    *ForkInfo         // fork record the plan was made against
	have    map[uint64][]byte // versions between base and candidate found in history
	missing []uint64          // versions to fetch, highest first
}

// plan applies the acceptance rules that depend only on the store and works
// out which versions are missing. It does local file I/O only and never calls
// fetch.
func (s *Store) plan(cand *Roster, h string) installPlan {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := installPlan{base: s.cur, fork: s.fork, have: map[uint64][]byte{}}
	if s.cur != nil && cand.Seq <= s.cur.Seq {
		p.done = true
		old, err := os.ReadFile(s.histPath(cand.Seq))
		if err != nil {
			p.err = fmt.Errorf("roster seq %d is not newer than current %d", cand.Seq, s.cur.Seq)
			return p
		}
		oh, _ := Hash(old)
		if oh == h {
			return p // already installed: (false, nil)
		}
		s.fork = &ForkInfo{Seq: cand.Seq, Hashes: []string{oh, h}, Since: ids.Now()}
		_ = fsutil.WriteJSONAtomic(filepath.Join(s.dir, "fork.json"), s.fork, 0o600)
		p.err = ErrFork
		return p
	}
	if s.fork != nil && cand.Seq <= s.fork.Seq {
		p.done = true
		p.err = fmt.Errorf("%w: refusing seq %d until a seq above %d arrives", ErrFork, cand.Seq, s.fork.Seq)
		return p
	}
	if s.cur == nil {
		return p
	}
	for seq := cand.Seq - 1; seq > s.cur.Seq; seq-- {
		if b, err := os.ReadFile(s.histPath(seq)); err == nil {
			p.have[seq] = b
		} else {
			p.missing = append(p.missing, seq)
		}
	}
	return p
}

// commit verifies the whole chain from the current roster to the candidate and
// publishes it, all under the lock and with local file I/O only. It reports
// moved=true, having changed nothing, if the store is no longer in the state
// the plan was made against. History files are written before current.json
// and the in-memory pointer, so a reader sees the old current or the new one;
// if any write fails, the files this call created are removed again.
func (s *Store) commit(cand *Roster, raw []byte, p installPlan, fetched map[uint64][]byte) (moved bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != p.base || s.fork != p.fork {
		return true, nil
	}
	chain := [][]byte{raw}
	if s.cur != nil {
		for seq := cand.Seq - 1; seq > s.cur.Seq; seq-- {
			b, ok := p.have[seq]
			if !ok {
				b = fetched[seq]
			}
			chain = append([][]byte{b}, chain...)
		}
		chain = append([][]byte{s.raw}, chain...)
		for i := 1; i < len(chain); i++ {
			r, err := verifySignature(chain[i], s.coord)
			if err != nil {
				return false, err
			}
			ph, _ := Hash(chain[i-1])
			prev, _ := Parse(chain[i-1])
			if r.Seq != prev.Seq+1 || r.Prev != ph {
				return false, fmt.Errorf("roster prev chain broken at seq %d", r.Seq)
			}
		}
		chain = chain[1:]
	}
	if err := s.publishLocked(chain, cand, raw); err != nil {
		return false, err
	}
	return false, nil
}

// publishLocked writes the versions in chain to history, then current.json,
// then moves the in-memory current to cand (whose bytes are raw, the last
// element of chain). History files go first, so a reader sees the old current
// or the new one and a crash never leaves current.json pointing at a missing
// ancestor; if a write fails before current.json is replaced, the files this
// call created are removed again. If current.json was replaced but the write
// still reported an error, the publish is in effect: memory follows the disk
// and the error carries ErrNotDurable. Caller holds s.mu and has verified the
// chain.
func (s *Store) publishLocked(chain [][]byte, cand *Roster, raw []byte) error {
	var created []string
	undo := func() {
		for _, path := range created {
			os.Remove(path)
		}
	}
	for _, b := range chain {
		r, _ := Parse(b)
		path := s.histPath(r.Seq)
		// A file that is not there yet is ours to remove, and is listed before
		// it is written: a write that reports an error may still have put it
		// in place (its rename landed, its directory sync failed). A file that
		// was already there is never removed.
		if _, statErr := os.Stat(path); os.IsNotExist(statErr) {
			created = append(created, path)
		}
		if err := fsutil.WriteFileAtomic(path, b, 0o644); err != nil {
			undo()
			return err
		}
	}
	current := filepath.Join(s.dir, "current.json")
	if err := fsutil.WriteFileAtomic(current, raw, 0o644); err != nil {
		// The write failed, but its rename may have landed. What is on disk
		// decides: a restart loads current.json, so memory must agree with it.
		if onDisk, rerr := os.ReadFile(current); rerr != nil || !bytes.Equal(onDisk, raw) {
			undo() // the old current.json is still there: nothing took effect
			return err
		}
		// The new version is in effect. Its history stays, memory moves to it,
		// and the caller is told it is not proven durable.
		s.adoptLocked(cand, raw)
		return fmt.Errorf("%w: %w", ErrNotDurable, err)
	}
	s.adoptLocked(cand, raw)
	return nil
}

// adoptLocked makes cand (whose bytes are raw) the current roster in memory
// and clears any fork record, as every publish that took effect does. Caller
// holds s.mu.
func (s *Store) adoptLocked(cand *Roster, raw []byte) {
	s.cur, s.raw = cand, raw
	if s.fork != nil {
		s.fork = nil
		os.Remove(filepath.Join(s.dir, "fork.json"))
	}
}

// InstallSegment installs a run of consecutive roster versions carried by a
// peer, all or nothing. Carriage is data, not authority: the run must start at
// the version after current, every version must verify against the pinned
// coordinator key, and each must link to the hash of the one before it. If
// anything fails, nothing is written and the error says why. Versions at or
// below current are ignored without being compared with ours, so a carried
// segment can never raise a fork record; only Install, with a candidate
// offered as a roster, applies the fork rules. A recorded fork still blocks a
// segment that does not rise above it. It never calls out of the store, so it
// is safe to run under the caller's own locks. It returns how many versions
// became part of history (the last one is current).
func (s *Store) InstallSegment(versions [][]byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		return 0, errors.New("roster segment: no base roster")
	}
	var fresh [][]byte
	for _, b := range versions {
		r, err := Parse(b)
		if err != nil {
			return 0, fmt.Errorf("roster segment: unreadable version: %w", err)
		}
		if r.Seq > s.cur.Seq {
			fresh = append(fresh, b)
		}
	}
	if len(fresh) == 0 {
		return 0, nil
	}
	chain := append([][]byte{s.raw}, fresh...)
	var top *Roster
	for i := 1; i < len(chain); i++ {
		r, err := verifySignature(chain[i], s.coord)
		if err != nil {
			return 0, fmt.Errorf("roster segment: %w", err)
		}
		prev, _ := Parse(chain[i-1])
		ph, _ := Hash(chain[i-1])
		if r.Seq != prev.Seq+1 || r.Prev != ph {
			return 0, fmt.Errorf("roster segment: prev chain broken at seq %d", r.Seq)
		}
		top = r
	}
	// Only the version that becomes current is held to the endpoint rule; the
	// ones below it are history.
	if err := CheckEndpoints(top); err != nil {
		return 0, fmt.Errorf("roster segment: %w", err)
	}
	if s.fork != nil && top.Seq <= s.fork.Seq {
		return 0, fmt.Errorf("%w: refusing carried seq %d until a seq above %d arrives", ErrFork, top.Seq, s.fork.Seq)
	}
	if err := s.publishLocked(fresh, top, fresh[len(fresh)-1]); err != nil {
		if errors.Is(err, ErrNotDurable) {
			return len(fresh), err // in history and current, not proven durable
		}
		return 0, err
	}
	return len(fresh), nil
}

// Install applies the acceptance rules of SPEC 2 to a candidate. fetch, if
// not nil, returns missing intermediate versions from the peer that offered it.
// It returns (true, nil) when the candidate became current.
//
// fetch is never called with the store lock held: it may do network I/O and
// may itself read the store (the daemon's does, to find the peer's address).
// Install works in three steps. It plans under the lock, fetches what is
// missing without it, then takes the lock again and publishes only if the
// store is still in the state it planned against. If it is not (another
// Install published meanwhile), it starts over from the new current roster, up
// to maxInstallAttempts times, and then returns ErrBaseMoved. A failed attempt
// publishes and keeps nothing. Every version in the chain is verified against
// the pinned coordinator key and its parent's hash before anything is written.
func (s *Store) Install(raw []byte, fetch func(seq uint64) ([]byte, error)) (bool, error) {
	cand, err := Verify(raw, s.coord)
	if err != nil {
		return false, err
	}
	h, err := Hash(raw)
	if err != nil {
		return false, err
	}
	var lastBase uint64
	for attempt := 1; attempt <= maxInstallAttempts; attempt++ {
		p := s.plan(cand, h)
		if p.done {
			return p.ok, p.err
		}
		if p.base != nil {
			lastBase = p.base.Seq
		}
		fetched := map[uint64][]byte{}
		for _, seq := range p.missing {
			if fetch == nil {
				return false, fmt.Errorf("roster chain gap: seq %d missing", seq)
			}
			b, err := fetch(seq)
			if err != nil {
				return false, fmt.Errorf("roster chain gap: fetch seq %d: %w", seq, err)
			}
			fetched[seq] = b
		}
		moved, err := s.commit(cand, raw, p, fetched)
		if errors.Is(err, ErrNotDurable) {
			return true, err // in effect, not proven durable
		}
		if err != nil {
			return false, err
		}
		if !moved {
			return true, nil
		}
	}
	return false, fmt.Errorf("%w: seq %d could not be installed in %d attempts; the current roster changed each time (last base seq %d)",
		ErrBaseMoved, cand.Seq, maxInstallAttempts, lastBase)
}

// IncomingDir is where a carried roster file may be dropped.
func (s *Store) IncomingDir() string { return filepath.Join(s.dir, "incoming") }
