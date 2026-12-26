// Package delegation is the accounting for a Keeper grant that a steward
// re-delegates to a worker (SPEC 7, the user's decision on non-dispatch and
// dispatch mode).
//
// It is accounting, not policy: it records who was given what, by whom, for how
// long and over which exact slice of the data, and it refuses - in so many
// words, in the audit - a re-delegation the grant does not cover. It does not
// decide whether a request should be granted, does not talk to agents, and does
// not move any data.
//
// The chain is the point. Every record names the grant, the record it continues
// (or nothing, when its signer holds the grant), its own signer, its worker and
// the exact slice - content hashes and row ranges, never a description. An
// auditor walking parent links from a worker's record back to the grant
// reconstructs requester -> steward -> worker without reading a single message
// body.
//
// Keeper authority is not a property of the document. A grant's signer must be
// the node the caller says is the Keeper; a roster lookup that resolves any
// member's key cannot, on its own, authorize a grant. AddGrant therefore takes
// the Keeper's identity as an argument and refuses a grant that names any other
// node as Keeper, and a Keeper may not also be the requester.
//
// Clearance is still not decided. Whether levels are an ordered ladder, a set
// of compartments or a signed rank is a policy decision, so this package never
// guesses. It takes the data's authoritative label (from the message) and the
// worker's clearance (from the roster) as arguments and refuses when either is
// unknown; a labelled dataset is refused unless the caller supplies the one
// comparison function. A record that omits a label can no longer pass a
// dataset the message says is labelled.
package delegation

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// Refusal reasons. Each is a stable token an operator can grep for.
const (
	ReasonUnknownGrant      = "unknown_grant"
	ReasonNotRedelegable    = "redelegation_not_allowed"
	ReasonWorkerNotListed   = "worker_not_allowed"
	ReasonGrantExpired      = "grant_expired"
	ReasonParentExpired     = "parent_expired"
	ReasonNotTheHolder      = "not_the_holder"
	ReasonBadSignature      = "bad_signature"
	ReasonNotTheKeeper      = "not_the_keeper"
	ReasonKeeperIsRequester = "keeper_is_requester"
	ReasonBadParent         = "bad_parent"
	ReasonSliceWidened      = "slice_widened"
	ReasonEmptySlice        = "empty_slice"
	ReasonPurposeChanged    = "purpose_changed"
	ReasonClearance         = "clearance_undecided"
	ReasonBadDocument       = "bad_document"
	// Batch nineteen: an authorisation is bound to the roster it was issued
	// under, may carry one transit, and is only as good as the ledger that
	// records it.
	ReasonRosterUnbound     = "roster_unbound"
	ReasonRosterSeqUnknown  = "roster_seq_unknown"
	ReasonKeeperNotInRoster = "keeper_not_in_roster"
	ReasonKeeperLeftRoster  = "keeper_left_roster"
	ReasonGrantUsed         = "grant_already_used"
	ReasonLedgerUnsound     = "ledger_unverifiable"

	// Batch twenty: authority comes from the roster, consumption is one
	// atomic step, a retry is named as a replay, nothing is admitted that is
	// already past its time, and a document the journal does not name is not
	// authority.
	ReasonKeeperNotDesignated = "keeper_not_designated"
	ReasonGrantReplay         = "grant_replay"
	ReasonRecordExpired       = "record_expired"
	ReasonBadIssueTime        = "bad_issue_time"
	ReasonClearanceUnbound    = "clearance_unbound"
	ReasonAuditFailed         = "audit_failed"
)

// ErrRefused wraps every refusal so a caller can tell a rule from a disk error.
// LedgerPosition and LedgerTip are the place in the ledger the refusal was
// decided at: the number of committed entries, and the tip hash then.
type ErrRefused struct {
	Reason         string
	Detail         string
	LedgerPosition uint64
	LedgerTip      string
	// AuditFailed says the refusal itself could not be written to the audit.
	// The reason code is kept: a caller that greps the code must still find
	// it, and the missing audit line must not turn the answer into prose.
	AuditFailed bool
}

func (e *ErrRefused) Error() string {
	s := "delegation refused: " + e.Reason + ": " + e.Detail
	if e.AuditFailed {
		s += " (the refusal itself could not be audited)"
	}
	if e.LedgerTip != "" || e.LedgerPosition > 0 {
		s += fmt.Sprintf(" (checked against ledger entry %d, tip %s)", e.LedgerPosition, shortHash(e.LedgerTip))
	}
	return s
}

// Refused reports the reason of a refusal, or "".
func Refused(err error) string {
	var r *ErrRefused
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}

// RowRange is an inclusive range of rows of one named dataset.
type RowRange struct {
	Dataset string `json:"dataset"`
	From    int64  `json:"from"`
	To      int64  `json:"to"`
}

// Slice is exactly which data a delegation covers: content hashes and row
// ranges of named datasets. A description is not a slice; a hash and a named
// range are.
type Slice struct {
	Blobs []string   `json:"blobs,omitempty"`
	Rows  []RowRange `json:"rows,omitempty"`
	// Clearance is the label the record claims the data carries. It is not
	// authoritative: the message supplies the authoritative label and Delegate
	// refuses when the two disagree.
	Clearance string `json:"clearance,omitempty"`
}

// Empty reports whether the slice names nothing.
func (s Slice) Empty() bool { return len(s.Blobs) == 0 && len(s.Rows) == 0 }

// Within reports whether s is covered by outer: every blob named here is named
// there, and every row range here lies inside a range of the same dataset
// there. A row of a different dataset is never inside, whatever its numbers.
func (s Slice) Within(outer Slice) bool {
	blobs := map[string]bool{}
	for _, b := range outer.Blobs {
		blobs[b] = true
	}
	for _, b := range s.Blobs {
		if !blobs[b] {
			return false
		}
	}
	for _, r := range s.Rows {
		inside := false
		for _, o := range outer.Rows {
			if r.Dataset == o.Dataset && r.From >= o.From && r.To <= o.To {
				inside = true
				break
			}
		}
		if !inside {
			return false
		}
	}
	return true
}

// Grant is a Keeper's permission, signed by the Keeper's own key. It names the
// dataset it authorizes and the exact slice of it a delegation may move, so the
// first hop is bounded by the grant and not only by grant expiry.
type Grant struct {
	V         int    `json:"v"`
	Keeper    string `json:"keeper"`    // node id of the Keeper that signed it
	Requester string `json:"requester"` // the node the grant is given to
	Purpose   string `json:"purpose"`
	Dataset   string `json:"dataset"` // the dataset this grant authorizes
	Slice     Slice  `json:"slice"`   // the part of Dataset a delegation may move
	IssuedAt  string `json:"issued_at"`
	ExpiresAt string `json:"expires_at"`
	// RosterSeq is the sequence of the roster the Keeper's authority came
	// from. An authorisation is bound to the roster it was issued under: a
	// grant naming a sequence this node never installed is refused as that
	// (not as an unknown grant), and one whose Keeper has since left the
	// roster cannot carry a transit however well it verifies.
	RosterSeq  uint64   `json:"roster_seq,omitempty"`
	Redelegate bool     `json:"redelegate"`
	Allow      []string `json:"allow,omitempty"` // node ids a re-delegation may name
	Sig        string   `json:"sig,omitempty"`
}

// Record is one re-delegation, signed by the delegator's own key.
type Record struct {
	V         int    `json:"v"`
	Grant     string `json:"grant"`            // the grant's id (hash of its signed form)
	Parent    string `json:"parent,omitempty"` // previous record's id, "" when the signer holds the grant
	Delegator string `json:"delegator"`
	Worker    string `json:"worker"`
	// Purpose is inherited from the grant exactly; it may not be rewritten.
	Purpose string `json:"purpose"`
	Slice   Slice  `json:"slice"`
	// DataLabel and WorkerClearance are the clearance decision, and they are
	// inside the signature (batch twenty). Before this the comparison was fed
	// two strings by the caller, and two empty ones meant "no restriction";
	// now the delegator states the label the data carries and the clearance
	// the worker is being given, both are required, and a caller that
	// disagrees with either is refused rather than believed.
	DataLabel       string `json:"data_label"`
	WorkerClearance string `json:"worker_clearance"`
	// Persist: the worker may keep the data after it is done. Default is no
	// persistence; persisting has to be asked for here, and is audited as such.
	Persist   bool   `json:"persist"`
	IssuedAt  string `json:"issued_at"`
	ExpiresAt string `json:"expires_at,omitempty"` // empty: inherit min(grant, parent)
	Sig       string `json:"sig,omitempty"`
}

// KeyLookup resolves a node id to its roster signing key.
type KeyLookup func(node string) (ed25519.PublicKey, bool)

// SeqKeyLookup resolves a node id under the roster sequence that applied at
// the time the document was signed. A chain is history: the key that signed a
// hop is the one its own roster pinned, not whatever the node holds today
// (batch twenty-two, item 14).
type SeqKeyLookup func(seq uint64, node string) (ed25519.PublicKey, bool)

// ClearanceCheck compares the data's authoritative label with the worker's
// clearance. It returns nil when the worker may receive the data. Supplying one
// is the policy decision SPEC 7 leaves open; the accounting only calls it.
type ClearanceCheck func(dataLabel, workerClearance string) error

// RosterFacts answers what the ledger must know about the signed roster: which
// sequences were ever installed on this node, who was a member at one, who held
// Keeper authority at one, and which signing key that sequence pinned for a
// node. The ledger does not read the roster store itself; the daemon supplies
// the facts.
//
// It is an interface, and not a map, because the store is the authority: a
// sequence this node never installed must come back as "not known", never as
// "no members".
type RosterFacts interface {
	// CurrentSeq is the sequence of the installed roster.
	CurrentSeq() uint64
	// KeeperAt names the node that held Keeper authority under roster seq, and
	// "" when that sequence designates none. known is false when the sequence
	// was never installed here. The ledger resolves the authority from this
	// and never from the caller (batch twenty, item 4).
	KeeperAt(seq uint64) (node string, known bool)
	// KeyAt is the signing key roster seq pins for node, and false when that
	// sequence does not name the node. An authorisation is verified against
	// the key its own sequence pinned, not against whatever key the node
	// holds today.
	KeyAt(seq uint64, node string) (ed25519.PublicKey, bool)
}

// DocProblem is one document on disk the ledger will not treat as authority:
// a file the journal never committed, or a committed document whose file is
// missing or no longer hashes to its own name.
type DocProblem struct {
	Kind    string `json:"kind"` // "grant" or "delegation"
	ID      string `json:"id,omitempty"`
	File    string `json:"file"`
	Problem string `json:"problem"`
}

// Ledger is the append-only store of grants and records, and the rules that
// decide whether a record may be appended.
type Ledger struct {
	dir       string
	lookup    KeyLookup
	audit     func(map[string]any) error
	clearance ClearanceCheck
	facts     RosterFacts
	now       func() time.Time

	// mu guards the two maps. commit is the write lock: the single-use check,
	// the audit of the intent, the document write and the journal append are
	// one step under it, so two callers cannot both find an authorisation
	// unused (batch twenty, items 2 and 3).
	mu     sync.Mutex
	commit sync.Mutex

	grants  map[string]json_raw
	records map[string]json_raw
	journal *Journal

	// uncommitted and damaged are what the load found on disk that the
	// journal does not make authority. They are reported, never loaded.
	uncommitted []DocProblem
	damaged     []DocProblem

	// hookBeforeCommit runs inside the write lock, after the intent is
	// audited and before the document is written. It exists so a test can
	// hold the lock open at the exact point the batch-twenty race was; it is
	// nil in production.
	hookBeforeCommit func()
}

type json_raw = []byte

// SetClearance installs the comparison function. With none, a labelled dataset
// is refused (fail closed): the policy is not invented here.
func (l *Ledger) SetClearance(c ClearanceCheck) { l.clearance = c }

// SetRosterFacts installs the roster the ledger checks an authorisation
// against. With none, every grant and every transit is refused (fail closed):
// "no roster to check" is not "unrestricted".
func (l *Ledger) SetRosterFacts(f RosterFacts) { l.facts = f }

// Journal is the ledger's append-only order, for an operator's view.
func (l *Ledger) Journal() *Journal { return l.journal }

// Open loads the ledger under <dataDir>/state/delegation. Only the documents
// the journal commits are loaded: the journal is the order and the record of
// what was ever authority, so a readable file it does not name is reported as
// a stray document and confers nothing (batch twenty, item 1). A document that
// fails to parse is reported rather than deleted, and cannot be used as a
// parent.
func Open(dataDir string, lookup KeyLookup, audit func(map[string]any) error) (*Ledger, error) {
	l := &Ledger{dir: filepath.Join(dataDir, "state", "delegation"), lookup: lookup, audit: audit,
		now: time.Now, grants: map[string]json_raw{}, records: map[string]json_raw{}}
	j, err := openJournal(l.dir, journalWriter)
	if err != nil {
		return nil, err
	}
	l.journal = j
	for _, sub := range []string{"grants", "records"} {
		if err := os.MkdirAll(filepath.Join(l.dir, sub), 0o700); err != nil {
			return nil, err
		}
	}
	l.loadCommitted()
	return l, nil
}

// loadCommitted fills the two maps from the journal and nothing else.
//
// For every committed entry the document file must exist, sit under the kind's
// directory, and still hash to the id the entry names (the file is named by
// that hash, so a changed body is a different document). Anything else is put
// in uncommitted or damaged and left out of the maps: a document the journal
// did not commit is not authority, whatever it says.
func (l *Ledger) loadCommitted() {
	want := map[string]string{} // id -> kind ("grants"/"records")
	for _, e := range l.journal.Entries() {
		sub := "grants"
		if e.Kind == JournalRecord {
			sub = "records"
		}
		want[e.ID] = sub
	}
	// reported names the committed documents whose file was read and found
	// damaged (unreadable or no longer hashing to its name). The pass below
	// already said why they are damaged; the final pass is only for committed
	// documents with no file on disk, and must not add a second, blunter
	// finding that says the file is missing when it is right there.
	reported := map[string]bool{}
	for _, sub := range []string{"grants", "records"} {
		kind := JournalGrant
		if sub == "records" {
			kind = JournalRecord
		}
		ents, err := os.ReadDir(filepath.Join(l.dir, sub))
		if err != nil {
			continue
		}
		for _, e := range ents {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			id := idFromFile(e.Name())
			path := filepath.Join(l.dir, sub, e.Name())
			if want[id] != sub {
				l.uncommitted = append(l.uncommitted, DocProblem{Kind: kind, ID: id, File: path,
					Problem: "the journal does not commit this document: it was never recorded, so it confers no authority"})
				continue
			}
			b, err := os.ReadFile(path)
			if err != nil {
				reported[id] = true
				l.damaged = append(l.damaged, DocProblem{Kind: kind, ID: id, File: path, Problem: "the file cannot be read: " + err.Error()})
				continue
			}
			got, err := idOf(b)
			if err != nil || got != id {
				reported[id] = true
				l.damaged = append(l.damaged, DocProblem{Kind: kind, ID: id, File: path,
					Problem: fmt.Sprintf("the file no longer hashes to its name (it hashes to %s): it is not the document the journal committed", shortHash(got))})
				continue
			}
			if sub == "grants" {
				l.grants[id] = b
			} else {
				l.records[id] = b
			}
		}
	}
	for id, sub := range want {
		if reported[id] {
			continue
		}
		have := l.grants[id]
		if sub == "records" {
			have = l.records[id]
		}
		if have == nil {
			kind := JournalGrant
			if sub == "records" {
				kind = JournalRecord
			}
			l.damaged = append(l.damaged, DocProblem{Kind: kind, ID: id,
				File:    filepath.Join(l.dir, sub, strings.TrimPrefix(id, "sha256:")+".json"),
				Problem: "the journal commits this document and the file is missing or unreadable: the ledger is damaged"})
		}
	}
}

// Uncommitted lists the documents found on disk that the journal never
// committed. They are not authority and were not loaded.
func (l *Ledger) Uncommitted() []DocProblem {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]DocProblem(nil), l.uncommitted...)
}

// Damaged lists the documents the journal commits whose file is missing,
// unreadable or no longer matches its own name. They were not loaded.
func (l *Ledger) Damaged() []DocProblem {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]DocProblem(nil), l.damaged...)
}

// canonical is the signed bytes of a document: the JSON without its sig member,
// through the canonicaliser, so a re-serialisation cannot change what was
// signed.
func canonical(raw []byte) ([]byte, error) {
	x, err := jcs.Decode(raw)
	if err != nil {
		return nil, err
	}
	m, ok := x.(map[string]any)
	if !ok {
		return nil, errors.New("delegation: not a JSON object")
	}
	delete(m, "sig")
	return jcs.Encode(m)
}

// idFromFile turns a grant or record file name back into the id it holds: the
// files are named by the hex alone (a colon is not a legal file name character
// on Windows), while every reference to them uses the "sha256:" form.
func idFromFile(name string) string {
	return "sha256:" + strings.TrimSuffix(name, ".json")
}

func idOf(raw []byte) (string, error) {
	c, err := canonical(raw)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(c)
	return "sha256:" + hex.EncodeToString(h[:]), nil
}

// SignGrant signs a grant with the Keeper's key and returns its signed bytes.
func SignGrant(g *Grant, keeperPrivate ed25519.PrivateKey) ([]byte, error) {
	g.V = 1
	if g.IssuedAt == "" {
		g.IssuedAt = ids.Now()
	}
	if g.Keeper == "" || g.Requester == "" || g.Purpose == "" || g.Dataset == "" {
		return nil, errors.New("delegation: a grant needs a keeper, a requester, a purpose and a dataset")
	}
	if g.Slice.Empty() {
		return nil, errors.New("delegation: a grant must name the slice of its dataset it authorizes")
	}
	if _, err := ids.Parse(g.ExpiresAt); err != nil {
		return nil, fmt.Errorf("delegation: grant expires_at: %w", err)
	}
	// The window has to be a window: a grant that expires before it was
	// issued is not an authority anybody can use, and the ledger refuses it
	// at admission as well (batch twenty, item 7).
	iss, err := ids.Parse(g.IssuedAt)
	if err != nil {
		return nil, fmt.Errorf("delegation: grant issued_at: %w", err)
	}
	exp, err := ids.Parse(g.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("delegation: grant expires_at: %w", err)
	}
	if !exp.After(iss) {
		return nil, fmt.Errorf("delegation: the grant expires at %s, which is not after it was issued at %s", g.ExpiresAt, g.IssuedAt)
	}
	if g.RosterSeq == 0 {
		// An authorisation is bound to the roster it was issued under; one that
		// names no sequence could never be checked at use.
		return nil, errors.New("delegation: a grant must name the roster sequence it is issued under")
	}
	raw, err := withoutSig(g)
	if err != nil {
		return nil, err
	}
	c, err := canonical(raw)
	if err != nil {
		return nil, err
	}
	g.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(keeperPrivate, c))
	return marshal(g)
}

// SignRecord signs a re-delegation with the delegator's key and returns its
// signed bytes.
func SignRecord(r *Record, delegatorPrivate ed25519.PrivateKey) ([]byte, error) {
	r.V = 1
	if r.IssuedAt == "" {
		r.IssuedAt = ids.Now()
	}
	if r.Purpose == "" {
		return nil, errors.New("delegation: a record inherits the grant's purpose and must carry it")
	}
	// The clearance is part of what the delegator signs (batch twenty, item
	// 5). An omitted label is not "no restriction": it is a document that
	// cannot be built, because the ledger would have nothing bound to check.
	if r.DataLabel == "" {
		return nil, errors.New("delegation: a record must name the label the data carries (data_label); an empty label is not a pass")
	}
	if r.WorkerClearance == "" {
		return nil, errors.New("delegation: a record must name the clearance the worker is given (worker_clearance); an empty clearance is not a pass")
	}
	if r.Slice.Clearance != "" && r.Slice.Clearance != r.DataLabel {
		return nil, fmt.Errorf("delegation: the slice claims clearance %q and the record's data_label is %q: one delegation has one label", r.Slice.Clearance, r.DataLabel)
	}
	if _, err := ids.Parse(r.IssuedAt); err != nil {
		return nil, fmt.Errorf("delegation: record issued_at: %w", err)
	}
	if r.ExpiresAt != "" {
		exp, err := ids.Parse(r.ExpiresAt)
		if err != nil {
			return nil, fmt.Errorf("delegation: record expires_at: %w", err)
		}
		iss, err := ids.Parse(r.IssuedAt)
		if err != nil {
			return nil, fmt.Errorf("delegation: record issued_at: %w", err)
		}
		if !exp.After(iss) {
			return nil, fmt.Errorf("delegation: the record expires at %s, which is not after it was issued at %s", r.ExpiresAt, r.IssuedAt)
		}
	}
	raw, err := withoutSig(r)
	if err != nil {
		return nil, err
	}
	c, err := canonical(raw)
	if err != nil {
		return nil, err
	}
	r.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(delegatorPrivate, c))
	return marshal(r)
}

// withoutSig serialises a document whose signature is empty, which is what an
// empty sig member ends up as; it exists so the shape of "sign these bytes" is
// written once.
func withoutSig(v any) ([]byte, error) { return jcs.Marshal(v) }

func marshal(v any) ([]byte, error) { return jcs.Marshal(v) }

func unmarshal(raw []byte, v any) error { return jcs.Unmarshal(raw, v) }

// AddGrant verifies and records a Keeper grant and returns its id.
//
// The Keeper is resolved from the roster, never from the caller (batch twenty,
// item 4): the sequence the grant names has to be one this node held, it has to
// designate a Keeper, that node has to be the one the grant names, and the key
// the grant is verified with is the one that sequence pinned. A member that
// names itself Keeper is therefore refused by the roster, not by the document.
func (l *Ledger) AddGrant(raw []byte) (string, error) {
	var g Grant
	if err := unmarshal(raw, &g); err != nil {
		return "", l.refuse(ReasonBadDocument, "grant: "+err.Error(), map[string]any{})
	}
	ev := map[string]any{"keeper": g.Keeper, "requester": g.Requester, "roster_seq": g.RosterSeq}
	if g.Keeper == "" || g.Requester == "" || g.Purpose == "" || g.ExpiresAt == "" || g.Dataset == "" {
		return "", l.refuse(ReasonBadDocument, "a grant needs a keeper, a requester, a purpose, a dataset and an expiry", ev)
	}
	keeper, key, err := l.keeperAtIssue(&g, ev)
	if err != nil {
		return "", err
	}
	if err := verifySig(raw, g.Sig, key); err != nil {
		return "", l.refuse(ReasonBadSignature, "grant: "+err.Error(), map[string]any{"keeper": g.Keeper})
	}
	if g.Requester == keeper {
		return "", l.refuse(ReasonKeeperIsRequester, fmt.Sprintf("%q may not be both Keeper and requester on one grant", keeper), ev)
	}
	if g.Slice.Empty() {
		return "", l.refuse(ReasonBadDocument, "a grant must name the slice of its dataset it authorizes", ev)
	}
	if g.Redelegate && len(g.Allow) == 0 {
		return "", l.refuse(ReasonBadDocument, "a grant that allows re-delegation must name the nodes it allows", ev)
	}
	// Item 7: the window is checked at admission, not only at use. A grant
	// that is already past its end, or dated ahead of now, is refused here
	// and the refusal names the time it was decided against.
	if err := l.admitWindow("grant", g.IssuedAt, g.ExpiresAt, ev); err != nil {
		return "", err
	}
	id, err := idOf(raw)
	if err != nil {
		return "", err
	}
	// A journal that cannot be verified is not a ledger: refuse to extend it
	// rather than record a document nothing can place in order.
	if err := l.journal.Writable(); err != nil {
		return "", l.refuse(ReasonLedgerUnsound, err.Error(), ev)
	}
	if err := l.commitGrant(id, raw, &g, ev); err != nil {
		return "", err
	}
	return id, nil
}

// admitWindow validates a document's own window at admission: both times must
// parse, the end must be after the start, and neither may already be past.
func (l *Ledger) admitWindow(kind, issuedAt, expiresAt string, ev map[string]any) error {
	iss, err := ids.Parse(issuedAt)
	if err != nil {
		return l.refuse(ReasonBadIssueTime, fmt.Sprintf("the %s's issued_at %q cannot be read: %v", kind, issuedAt, err), ev)
	}
	exp, err := ids.Parse(expiresAt)
	if err != nil {
		return l.refuse(ReasonBadIssueTime, fmt.Sprintf("the %s's expires_at %q cannot be read: %v", kind, expiresAt, err), ev)
	}
	now := l.now()
	if !exp.After(iss) {
		return l.refuse(ReasonBadIssueTime,
			fmt.Sprintf("the %s was issued at %s and expires at %s, which is not after it", kind, issuedAt, expiresAt), ev)
	}
	if iss.After(now) {
		return l.refuse(ReasonBadIssueTime,
			fmt.Sprintf("the %s is dated %s, which is after now (%s): a document cannot be issued in the future", kind, issuedAt, ids.Format(now)), ev)
	}
	if !now.Before(exp) {
		reason := ReasonGrantExpired
		if kind != "grant" {
			reason = ReasonRecordExpired
		}
		return l.refuse(reason,
			fmt.Sprintf("the %s expired at %s (issued %s, now %s): it is refused at admission, not admitted and denied later",
				kind, expiresAt, issuedAt, ids.Format(now)), ev)
	}
	return nil
}

// commitGrant audits the intent, then writes the document and commits it to the
// journal. Nothing is visible to another caller before its audit line is on
// disk, and a commit that fails after the audit leaves no committed state
// (batch twenty, item 3).
func (l *Ledger) commitGrant(id string, raw []byte, g *Grant, ev map[string]any) error {
	l.commit.Lock()
	defer l.commit.Unlock()
	ev["event"] = "grant_recorded"
	ev["stage"] = "intent"
	ev["grant"] = id
	ev["keeper"] = g.Keeper
	ev["requester"] = g.Requester
	ev["purpose"] = g.Purpose
	ev["dataset"] = g.Dataset
	ev["expires_at"] = g.ExpiresAt
	ev["roster_seq"] = g.RosterSeq
	ev["redelegate"] = g.Redelegate
	if err := l.auditEvent(ev); err != nil {
		return l.auditRefused(err, "the grant")
	}
	if l.hookBeforeCommit != nil {
		l.hookBeforeCommit()
	}
	if err := l.write("grants", id, raw); err != nil {
		return err
	}
	pos, jerr := l.journal.Append(JournalGrant, id, g.RosterSeq)
	if pos < 0 {
		l.rollback("grants", id)
		l.aborted("grant", id, jerr)
		return fmt.Errorf("delegation: the grant was not recorded because the ledger journal refused it: %w", jerr)
	}
	l.mu.Lock()
	l.grants[id] = raw
	l.mu.Unlock()
	if jerr != nil {
		// The line is the commit; only the head file was not rewritten, and the
		// next open repairs it from the journal itself.
		return fmt.Errorf("delegation: the grant is recorded but the ledger journal's head could not be written: %w", jerr)
	}
	return nil
}

// keeperAtIssue resolves the Keeper from the roster the grant names. The
// sequence must be one this node held, it must designate a Keeper, that node
// must be the one the grant names, and the key returned is the one the
// sequence pinned for it - so a node that changed keys, or that rejoined the
// roster under someone else's authority, cannot revive an old approval.
func (l *Ledger) keeperAtIssue(g *Grant, ev map[string]any) (string, ed25519.PublicKey, error) {
	if g.RosterSeq == 0 {
		return "", nil, l.refuse(ReasonRosterUnbound,
			"the grant does not name the roster sequence it was issued under; an authorisation is bound to a roster", ev)
	}
	facts := l.facts
	if facts == nil {
		return "", nil, l.refuse(ReasonRosterUnbound,
			fmt.Sprintf("this ledger has no roster to check roster seq %d against", g.RosterSeq), ev)
	}
	keeper, known := facts.KeeperAt(g.RosterSeq)
	if !known {
		return "", nil, l.refuse(ReasonRosterSeqUnknown,
			fmt.Sprintf("roster seq %d was never installed on this node (the current sequence is %d); an authorisation must name a roster that was current when it was issued",
				g.RosterSeq, facts.CurrentSeq()), ev)
	}
	if keeper == "" {
		return "", nil, l.refuse(ReasonKeeperNotDesignated,
			fmt.Sprintf("roster seq %d designates no Keeper, so there is no authority an authorisation could come from", g.RosterSeq), ev)
	}
	if g.Keeper != keeper {
		return "", nil, l.refuse(ReasonNotTheKeeper,
			fmt.Sprintf("roster seq %d designates %q as the Keeper; this grant names %q, and the ledger takes the roster's word for who holds authority, not the document's",
				g.RosterSeq, keeper, g.Keeper), ev)
	}
	key, ok := facts.KeyAt(g.RosterSeq, keeper)
	if !ok {
		return "", nil, l.refuse(ReasonKeeperNotInRoster,
			fmt.Sprintf("roster seq %d names no key for the Keeper %q, so the authorisation cannot be verified against the roster it claims", g.RosterSeq, keeper), ev)
	}
	return keeper, key, nil
}

// rosterAtUse is the same question asked again at the moment the data would be
// released: an authorisation issued under seq 8 does not survive seq 9 naming
// another node as the Keeper.
func (l *Ledger) rosterAtUse(g *Grant, facts RosterFacts, ev map[string]any) error {
	if _, _, err := l.keeperAtIssue(g, ev); err != nil {
		return err
	}
	cur := facts.CurrentSeq()
	keeper, known := facts.KeeperAt(cur)
	if !known || keeper != g.Keeper {
		return l.refuse(ReasonKeeperLeftRoster,
			fmt.Sprintf("the Keeper %q held authority under roster seq %d, and roster seq %d does not designate it: an authorisation does not outlive its Keeper's place in the roster",
				g.Keeper, g.RosterSeq, cur), ev)
	}
	return nil
}

// Delegate verifies and records one re-delegation, or refuses it and says why
// in the audit. It returns the record's id.
//
// dataLabel is the authoritative label of the data the record moves, from the
// message; workerClearance is the worker's clearance, from the roster. They are
// arguments because the evidence lives outside the signed record, and a record
// must not be able to hide a label the message carries.
func (l *Ledger) Delegate(raw []byte, dataLabel, workerClearance string) (string, error) {
	var r Record
	if err := unmarshal(raw, &r); err != nil {
		return "", l.refuse(ReasonBadDocument, "record: "+err.Error(), map[string]any{})
	}
	ev := map[string]any{"grant": r.Grant, "parent": r.Parent, "delegator": r.Delegator, "worker": r.Worker,
		"persist": r.Persist, "slice_blobs": len(r.Slice.Blobs), "slice_rows": len(r.Slice.Rows)}
	if r.Grant == "" || r.Delegator == "" || r.Worker == "" {
		return "", l.refuse(ReasonBadDocument, "a record needs a grant, a delegator and a worker", ev)
	}
	if r.Slice.Empty() {
		return "", l.refuse(ReasonEmptySlice, "a delegation must name the exact slice it moves: hashes and row ranges", ev)
	}
	// Item 7: the record's own times are checked at admission too. A record
	// whose window has already closed is refused here, with the time named,
	// rather than recorded and denied at use.
	if err := l.admitRecordWindow(&r, ev); err != nil {
		return "", err
	}
	key, ok := l.lookup(r.Delegator)
	if !ok {
		return "", l.refuse(ReasonBadSignature, fmt.Sprintf("the delegator %q is not in the roster", r.Delegator), ev)
	}
	if err := verifySig(raw, r.Sig, key); err != nil {
		return "", l.refuse(ReasonBadSignature, err.Error(), ev)
	}

	l.mu.Lock()
	grantRaw, ok := l.grants[r.Grant]
	parentRaw, parentExists := l.records[r.Parent]
	l.mu.Unlock()
	if !ok {
		return "", l.refuse(ReasonUnknownGrant, fmt.Sprintf("no grant %q", r.Grant), ev)
	}
	var g Grant
	if err := unmarshal(grantRaw, &g); err != nil {
		return "", l.refuse(ReasonUnknownGrant, "the grant is unreadable: "+err.Error(), ev)
	}
	// The authorisation has to still stand at the moment the data would move:
	// bound to a roster this node held, and with its Keeper still on the roster
	// now. Batch nineteen, item 1.
	if err := l.rosterAtUse(&g, l.facts, ev); err != nil {
		return "", err
	}
	// Item 2: one transit per authorisation, decided from the ledger and not
	// from a timestamp window. The record's id is its own content hash, so the
	// same record offered twice is the same record (idempotent), while a second
	// root on the same grant is a second use whatever its request fingerprint.
	id, err := idOf(raw)
	if err != nil {
		return "", err
	}
	now := l.now()
	grantExp, err := ids.Parse(g.ExpiresAt)
	if err != nil {
		return "", l.refuse(ReasonBadDocument, "the grant's expires_at cannot be read: "+err.Error(), ev)
	}
	if now.After(grantExp) {
		// Item 4: expiry is enforced here, at use, and the refusal says which
		// of the two times applies - the window it was issued in, and the
		// moment the data would have been released.
		return "", l.refuse(ReasonGrantExpired,
			fmt.Sprintf("the authorisation was issued at %s for a window ending %s, and is being used at %s: it was valid when issued and has expired by the time the data would be released",
				g.IssuedAt, g.ExpiresAt, now.UTC().Format(time.RFC3339)), ev)
	}

	// Who may delegate onwards, and over what. The first hop is bounded by the
	// grant's own slice; every later hop by its parent's. "Unknown" is never
	// "unrestricted", so covered starts from the grant rather than from
	// everything.
	holder := g.Requester
	covered := g.Slice
	parentExp := grantExp
	if r.Parent != "" {
		if !parentExists {
			return "", l.refuse(ReasonBadParent, fmt.Sprintf("no record %q to continue", r.Parent), ev)
		}
		var p Record
		if err := unmarshal(parentRaw, &p); err != nil {
			return "", l.refuse(ReasonBadParent, "the parent record is unreadable: "+err.Error(), ev)
		}
		if p.Grant != r.Grant {
			return "", l.refuse(ReasonBadParent, "the parent continues a different grant", ev)
		}
		parentExp, err = l.ancestryExpiry(r.Parent, grantExp)
		if err != nil {
			return "", l.refuse(ReasonBadParent, "the parent's expiry cannot be established: "+err.Error(), ev)
		}
		if now.After(parentExp) {
			return "", l.refuse(ReasonParentExpired, fmt.Sprintf("the parent record expired at %s", ids.Format(parentExp)), ev)
		}
		holder, covered = p.Worker, p.Slice
	}
	if r.Delegator != holder {
		return "", l.refuse(ReasonNotTheHolder, fmt.Sprintf("only %q may delegate onwards; %q signed this record", holder, r.Delegator), ev)
	}
	if !g.Redelegate {
		return "", l.refuse(ReasonNotRedelegable, "the grant does not allow re-delegation", ev)
	}
	if !allowedNode(g.Allow, r.Worker) {
		return "", l.refuse(ReasonWorkerNotListed, fmt.Sprintf("the worker %q is not one of the nodes the grant allows (%s)",
			r.Worker, strings.Join(g.Allow, ",")), ev)
	}
	if !r.Slice.Within(covered) {
		return "", l.refuse(ReasonSliceWidened, "the slice is not inside the slice it continues", ev)
	}
	if r.Purpose != g.Purpose {
		return "", l.refuse(ReasonPurposeChanged, fmt.Sprintf("the purpose is inherited from the grant (%q) and may not be rewritten to %q",
			g.Purpose, r.Purpose), ev)
	}
	// Every hop is bounded by the tightest of its parent and the grant. An
	// omitted child expiry inherits that minimum, never the grant's later
	// deadline.
	childExp := parentExp
	if grantExp.Before(childExp) {
		childExp = grantExp
	}
	if r.ExpiresAt != "" {
		exp, err := ids.Parse(r.ExpiresAt)
		if err != nil {
			return "", l.refuse(ReasonBadDocument, "expires_at: "+err.Error(), ev)
		}
		if exp.After(grantExp) {
			return "", l.refuse(ReasonBadDocument, "a delegation cannot outlive the grant it rests on", ev)
		}
		if exp.After(parentExp) {
			return "", l.refuse(ReasonBadDocument, "a delegation cannot outlive the record it continues", ev)
		}
		childExp = exp
	}
	if err := l.checkClearance(&r, dataLabel, workerClearance, ev); err != nil {
		return "", err
	}
	if _, ok := l.lookup(r.Worker); !ok {
		return "", l.refuse(ReasonBadDocument, fmt.Sprintf("the worker %q is not in the roster", r.Worker), ev)
	}
	// Items 2 and 3: consumption is one atomic step. The single-use check, the
	// audit of the intent, the document write and the journal append all happen
	// under the same write lock, so two callers cannot both find the
	// authorisation unused, and nothing is visible before its audit line is on
	// disk.
	if err := l.commitRecord(id, raw, &r, childExp, g.RosterSeq, ev); err != nil {
		return "", err
	}
	return id, nil
}

// admitRecordWindow validates a record's own issued_at, and its expires_at when
// it names one (an omitted expiry inherits the parent's, which is checked
// against the ancestry below).
func (l *Ledger) admitRecordWindow(r *Record, ev map[string]any) error {
	iss, err := ids.Parse(r.IssuedAt)
	if err != nil {
		return l.refuse(ReasonBadIssueTime, fmt.Sprintf("the record's issued_at %q cannot be read: %v", r.IssuedAt, err), ev)
	}
	now := l.now()
	if iss.After(now) {
		return l.refuse(ReasonBadIssueTime,
			fmt.Sprintf("the record is dated %s, which is after now (%s): a document cannot be issued in the future", r.IssuedAt, ids.Format(now)), ev)
	}
	if r.ExpiresAt == "" {
		return nil
	}
	exp, err := ids.Parse(r.ExpiresAt)
	if err != nil {
		return l.refuse(ReasonBadIssueTime, fmt.Sprintf("the record's expires_at %q cannot be read: %v", r.ExpiresAt, err), ev)
	}
	if !exp.After(iss) {
		return l.refuse(ReasonBadIssueTime,
			fmt.Sprintf("the record was issued at %s and expires at %s, which is not after it", r.IssuedAt, r.ExpiresAt), ev)
	}
	if !now.Before(exp) {
		return l.refuse(ReasonRecordExpired,
			fmt.Sprintf("the record expired at %s (issued %s, now %s): it is refused at admission, not admitted and denied later",
				r.ExpiresAt, r.IssuedAt, ids.Format(now)), ev)
	}
	return nil
}

// commitRecord is the one step that consumes the authorisation: check, audit
// the intent, write, append, and only then answer. A retry of the record that
// already committed is a replay and says so; a different root record on the
// same authorisation is a second transit.
func (l *Ledger) commitRecord(id string, raw []byte, r *Record, childExp time.Time, rosterSeq uint64, ev map[string]any) error {
	l.commit.Lock()
	defer l.commit.Unlock()
	if r.Parent == "" {
		if prev, used := l.rootRecordFor(r.Grant); used {
			if prev == id {
				return l.refuse(ReasonGrantReplay,
					fmt.Sprintf("record %s is already the one transit the authorisation %s carried: this is a replay of it, not a second delivery", id, r.Grant), ev)
			}
			return l.refuse(ReasonGrantUsed,
				fmt.Sprintf("the authorisation %s already carried its one transit (record %s); this record would be a second one", r.Grant, prev), ev)
		}
	}
	if err := l.journal.Writable(); err != nil {
		return l.refuse(ReasonLedgerUnsound, err.Error(), ev)
	}
	ev["event"] = "delegation"
	ev["stage"] = "intent"
	ev["record"] = id
	ev["expires_at"] = ids.Format(childExp)
	if err := l.auditEvent(ev); err != nil {
		return l.auditRefused(err, "the delegation")
	}
	// Persisting is never the default: it is allowed only because this record
	// asked for it, and the audit says so in its own event. That line lands
	// before the commit too: a persist nobody can see in the audit is a
	// durability decision taken without evidence.
	if r.Persist {
		if err := l.auditEvent(map[string]any{"event": "delegation_persist", "record": id, "worker": r.Worker,
			"delegator": r.Delegator, "grant": r.Grant, "persist": true, "stage": "intent"}); err != nil {
			return l.auditRefused(err, "the delegation's persist line")
		}
	}
	if l.hookBeforeCommit != nil {
		l.hookBeforeCommit()
	}
	if err := l.write("records", id, raw); err != nil {
		return err
	}
	pos, jerr := l.journal.Append(JournalRecord, id, rosterSeq)
	if pos < 0 {
		l.rollback("records", id)
		l.aborted("delegation", id, jerr)
		return fmt.Errorf("delegation: the record was not kept because the ledger journal refused it: %w", jerr)
	}
	l.mu.Lock()
	l.records[id] = raw
	l.mu.Unlock()
	if jerr != nil {
		return fmt.Errorf("delegation: the record is kept but the ledger journal's head could not be written: %w", jerr)
	}
	return nil
}

// rootRecordFor returns the record that is the one transit of grantID: the
// record whose parent is empty, because its signer holds the grant. There is at
// most one, and that is the single-use rule.
func (l *Ledger) rootRecordFor(grantID string) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for id, raw := range l.records {
		var r Record
		if err := unmarshal(raw, &r); err != nil {
			continue
		}
		if r.Grant == grantID && r.Parent == "" {
			return id, true
		}
	}
	return "", false
}

// effectiveExpiry is a record's expiry: its own if it names one, otherwise the
// grant's. Callers that know the record it continues clamp further.
func effectiveExpiry(r *Record, grantExp time.Time) (time.Time, error) {
	if r.ExpiresAt == "" {
		return grantExp, nil
	}
	exp, err := ids.Parse(r.ExpiresAt)
	if err != nil {
		return time.Time{}, err
	}
	if grantExp.Before(exp) {
		return grantExp, nil
	}
	return exp, nil
}

// ancestryExpiry is the effective expiry of the record parentID: the tightest
// of the grant and every record's own expiry from parentID back to the grant.
// Walking the whole ancestry is what makes an omitted expiry inherit a
// grandparent's tighter deadline, not the grant's later one.
func (l *Ledger) ancestryExpiry(parentID string, grantExp time.Time) (time.Time, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	eff := grantExp
	seen := map[string]bool{}
	cur := parentID
	for cur != "" {
		if seen[cur] {
			return time.Time{}, errors.New("the parent chain loops")
		}
		seen[cur] = true
		raw, ok := l.records[cur]
		if !ok {
			return time.Time{}, fmt.Errorf("no record %q in the parent chain", cur)
		}
		var r Record
		if err := unmarshal(raw, &r); err != nil {
			return time.Time{}, fmt.Errorf("record %s is unreadable: %w", cur, err)
		}
		if r.ExpiresAt != "" {
			exp, err := ids.Parse(r.ExpiresAt)
			if err != nil {
				return time.Time{}, fmt.Errorf("record %s: expires_at: %w", cur, err)
			}
			if exp.Before(eff) {
				eff = exp
			}
		}
		cur = r.Parent
	}
	return eff, nil
}

// checkClearance compares the clearance the delegation names with the data's
// label and the worker's clearance as the caller knows them. The record is the
// authority for both sides of the comparison (batch twenty, item 5): they are
// inside its signature, both are required, and a caller that disagrees with
// either is refused rather than believed. An empty value is never permissive.
func (l *Ledger) checkClearance(r *Record, msgLabel, callerClearance string, ev map[string]any) error {
	if r.DataLabel == "" || r.WorkerClearance == "" {
		return l.refuse(ReasonClearanceUnbound,
			fmt.Sprintf("the record does not name both the data's label and the worker's clearance (data_label=%q, worker_clearance=%q); an empty value is not a permissive one",
				r.DataLabel, r.WorkerClearance), ev)
	}
	if r.Slice.Clearance != "" && r.Slice.Clearance != r.DataLabel {
		return l.refuse(ReasonClearance,
			fmt.Sprintf("the slice claims clearance %q and the record's data_label is %q", r.Slice.Clearance, r.DataLabel), ev)
	}
	if msgLabel != "" && msgLabel != r.DataLabel {
		return l.refuse(ReasonClearance,
			fmt.Sprintf("the record says the data carries %q; the message it moves says %q", r.DataLabel, msgLabel), ev)
	}
	if callerClearance != "" && callerClearance != r.WorkerClearance {
		return l.refuse(ReasonClearance,
			fmt.Sprintf("the record says the worker is given clearance %q; the roster says %q", r.WorkerClearance, callerClearance), ev)
	}
	if l.clearance == nil {
		return l.refuse(ReasonClearance,
			fmt.Sprintf("the delegation names clearance %q over data labelled %q, and how clearances are compared is not decided; this must be settled before anything is delegated",
				r.WorkerClearance, r.DataLabel), ev)
	}
	if err := l.clearance(r.DataLabel, r.WorkerClearance); err != nil {
		return l.refuse(ReasonClearance,
			fmt.Sprintf("the worker's clearance %q does not cover the data's label %q: %v", r.WorkerClearance, r.DataLabel, err), ev)
	}
	return nil
}

// OpenReadOnly loads the ledger without creating or changing anything on disk:
// it is the operator's reader (`a2a delegation show`), not the daemon's writer.
// It applies the same rule as Open: only documents the journal commits are
// authority, so a stray file cannot make `delegation show` report a grant that
// was never recorded.
func OpenReadOnly(dataDir string) (*Ledger, error) {
	l := &Ledger{dir: filepath.Join(dataDir, "state", "delegation"), now: time.Now,
		grants: map[string]json_raw{}, records: map[string]json_raw{}}
	j, err := openJournal(l.dir, journalReader)
	if err != nil {
		return nil, err
	}
	l.journal = j
	l.loadCommitted()
	return l, nil
}

// RecordRaw returns a record's signed bytes.
func (l *Ledger) RecordRaw(id string) ([]byte, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.records[id]
	return b, ok
}

// GrantRaw returns a grant's signed bytes.
func (l *Ledger) GrantRaw(id string) ([]byte, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.grants[id]
	return b, ok
}

// ChainOfVerified is ChainOf plus the checks an operator must be able to trust
// before believing the chain: every hop's signature, the grant's signature,
// each record continuing the grant of its parent, and each slice lying inside
// the one it continues. Every error names the link it is about, so a partial
// chain is never mistaken for a whole one.
func (l *Ledger) ChainOfVerified(recordID string, lookup SeqKeyLookup) (*Chain, error) {
	c, err := l.ChainOf(recordID)
	if err != nil {
		return nil, err
	}
	if lookup == nil {
		return nil, errors.New("delegation: no key lookup")
	}
	graw, ok := l.GrantRaw(c.GrantID)
	if !ok {
		return nil, fmt.Errorf("delegation: no grant %q", c.GrantID)
	}
	// Every hop of one chain is authority the same grant handed down, so the
	// roster that applied is the one the grant names. Verifying against
	// today's roster instead reports a signature failure for a document that
	// was correct when it was made.
	seq := c.Grant.RosterSeq
	if seq == 0 {
		return nil, fmt.Errorf("delegation: grant %s names no roster sequence, so the keys that applied to it cannot be resolved", c.GrantID)
	}
	k, ok := lookup(seq, c.Grant.Keeper)
	if !ok {
		return nil, fmt.Errorf("delegation: grant %s: roster seq %d (the one it was issued under) does not name the keeper %q",
			c.GrantID, seq, c.Grant.Keeper)
	}
	if err := verifySig(graw, c.Grant.Sig, k); err != nil {
		return nil, fmt.Errorf("delegation: grant %s (keeper %s): %v", c.GrantID, c.Grant.Keeper, err)
	}
	var prev *Slice
	for i := range c.Steps {
		st := &c.Steps[i]
		raw, ok := l.RecordRaw(st.Record)
		if !ok {
			return nil, fmt.Errorf("delegation: no record %q", st.Record)
		}
		var r Record
		if err := unmarshal(raw, &r); err != nil {
			return nil, fmt.Errorf("delegation: record %s is unreadable: %v", st.Record, err)
		}
		key, ok := lookup(seq, r.Delegator)
		if !ok {
			return nil, fmt.Errorf("delegation: record %s: roster seq %d (the one the grant was issued under) does not name the delegator %q",
				st.Record, seq, r.Delegator)
		}
		if err := verifySig(raw, r.Sig, key); err != nil {
			return nil, fmt.Errorf("delegation: record %s (hop %d, %s -> %s): the signature %v", st.Record, i+1, r.Delegator, r.Worker, err)
		}
		if r.Grant != c.GrantID {
			return nil, fmt.Errorf("delegation: record %s continues grant %q, not %q", st.Record, r.Grant, c.GrantID)
		}
		if prev != nil && !st.Slice.Within(*prev) {
			return nil, fmt.Errorf("delegation: record %s (hop %d) names a slice that is not inside the slice hop %d handed over",
				st.Record, i+1, i)
		}
		s := st.Slice
		prev = &s
	}
	return c, nil
}

// Chain is one auditor's view of a delegation: the grant it rests on and the
// records from the requester down to the worker, reconstructed from the links
// alone.
type Chain struct {
	Grant     *Grant
	GrantID   string
	Requester string
	Steps     []Step
	Worker    string
	// WorkerPersist is the final worker's own persistence decision. It is not
	// OR'd with any earlier hop: a worker whose record says false may not keep
	// the data just because a steward above it opted in.
	WorkerPersist bool
	// WorkerExpiresAt is the final worker's effective deadline (the tightest of
	// its own, its parent's and the grant's).
	WorkerExpiresAt time.Time
}

// Step is one hop: who signed it, for whom, over what.
type Step struct {
	Record    string
	Delegator string
	Worker    string
	Slice     Slice
	Persist   bool
	// ExpiresAt is this hop's effective deadline.
	ExpiresAt time.Time
}

// ChainOf walks a record's parent links back to its grant. It reads no message
// body: everything it reports is in the signed records.
func (l *Ledger) ChainOf(recordID string) (*Chain, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var steps []Step
	seen := map[string]bool{}
	cur := recordID
	for cur != "" {
		if seen[cur] {
			return nil, errors.New("delegation: the record chain loops")
		}
		seen[cur] = true
		raw, ok := l.records[cur]
		if !ok {
			return nil, fmt.Errorf("delegation: no record %q", cur)
		}
		var r Record
		if err := unmarshal(raw, &r); err != nil {
			return nil, err
		}
		steps = append(steps, Step{Record: cur, Delegator: r.Delegator, Worker: r.Worker, Slice: r.Slice, Persist: r.Persist})
		if r.Parent == "" {
			grantRaw, ok := l.grants[r.Grant]
			if !ok {
				return nil, fmt.Errorf("delegation: no grant %q", r.Grant)
			}
			var g Grant
			if err := unmarshal(grantRaw, &g); err != nil {
				return nil, err
			}
			// Reverse: the steps come from the worker up; the chain reads from
			// the requester down.
			for i, j := 0, len(steps)-1; i < j; i, j = i+1, j-1 {
				steps[i], steps[j] = steps[j], steps[i]
			}
			grantExp, err := ids.Parse(g.ExpiresAt)
			if err != nil {
				grantExp = time.Time{}
			}
			parentExp := grantExp
			for i := range steps {
				var rr Record
				if b, ok := l.records[steps[i].Record]; ok {
					_ = unmarshal(b, &rr)
				}
				eff, eerr := effectiveExpiry(&rr, grantExp)
				if eerr != nil {
					eff = parentExp
				}
				if parentExp.Before(eff) {
					// Never later than the record it continues.
					eff = parentExp
				}
				steps[i].ExpiresAt = eff
				parentExp = eff
			}
			c := &Chain{Grant: &g, GrantID: r.Grant, Requester: g.Requester, Steps: steps}
			if len(steps) > 0 {
				c.Worker = steps[len(steps)-1].Worker
				c.WorkerPersist = steps[len(steps)-1].Persist
				c.WorkerExpiresAt = steps[len(steps)-1].ExpiresAt
			}
			return c, nil
		}
		cur = r.Parent
	}
	return nil, errors.New("delegation: the chain has no grant")
}

func allowedNode(allow []string, worker string) bool {
	for _, a := range allow {
		if a == worker {
			return true
		}
	}
	return false
}

func verifySig(raw []byte, sig string, key ed25519.PublicKey) error {
	b, err := base64.StdEncoding.DecodeString(sig)
	if err != nil {
		return errors.New("the signature is badly encoded")
	}
	c, err := canonical(raw)
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, c, b) {
		return errors.New("the signature does not verify")
	}
	return nil
}

func (l *Ledger) write(kind, id string, raw []byte) error {
	name := strings.TrimPrefix(id, "sha256:")
	_, err := fsutil.WriteFileAtomic(filepath.Join(l.dir, kind, name+".json"), raw, 0o600)
	return err
}

// rollback removes a document whose audit line did not land, so a failed audit
// leaves no half-state.
func (l *Ledger) rollback(kind, id string) {
	l.mu.Lock()
	if kind == "grants" {
		delete(l.grants, id)
	} else {
		delete(l.records, id)
	}
	l.mu.Unlock()
	name := strings.TrimPrefix(id, "sha256:")
	_ = os.Remove(filepath.Join(l.dir, kind, name+".json"))
}

func (l *Ledger) refuse(reason, detail string, ev map[string]any) error {
	ev["event"] = "delegation_refused"
	ev["reason"] = reason
	ev["detail"] = detail
	// Item 5: the refusal names the place in the ledger it was decided at, so a
	// later reader can reconstruct the decision: this many entries had been
	// committed, and this was the tip, when the answer was no.
	var pos uint64
	var tip string
	if l.journal != nil {
		pos, tip = l.journal.Position()
		ev["ledger_position"] = pos
		ev["ledger_tip"] = tip
	}
	r := &ErrRefused{Reason: reason, Detail: detail, LedgerPosition: pos, LedgerTip: tip}
	if err := l.auditEvent(ev); err != nil {
		// A refusal that cannot be audited is still a refusal: it keeps its
		// reason code and says the line is missing (batch twenty, item 8).
		r.Detail = fmt.Sprintf("%s (the refusal could not be audited: %v)", detail, err)
		r.AuditFailed = true
	}
	return r
}

// auditRefused is the answer when the audit line of an operation does not land:
// a refusal with its own reason code, not prose that loses it. Nothing was
// recorded, and the sentence says so.
func (l *Ledger) auditRefused(cause error, what string) error {
	var pos uint64
	var tip string
	if l.journal != nil {
		pos, tip = l.journal.Position()
	}
	return &ErrRefused{Reason: ReasonAuditFailed, AuditFailed: true, LedgerPosition: pos, LedgerTip: tip,
		Detail: fmt.Sprintf("the audit line for %s did not land, so nothing was recorded: %v", what, cause)}
}

// aborted reports a commit that failed after its intent was audited: the
// document is gone and the journal does not name it. The line is best effort -
// the operation has already failed, and its failure is what the caller is told.
func (l *Ledger) aborted(kind, id string, cause error) {
	_ = l.auditEvent(map[string]any{"event": "delegation_aborted", "kind": kind, "document": id,
		"reason": cause.Error(),
		"detail": "the intent was audited and the commit failed; the document was removed and the journal does not name it"})
}

// auditEvent writes one audit line and returns the error. A line that does not
// land is a failure of the operation, not a note: the caller rolls back. A
// ledger with no audit sink can record nothing at all (batch twenty, item 8):
// silence is not a successful audit.
func (l *Ledger) auditEvent(ev map[string]any) error {
	if l.audit == nil {
		return errors.New("this ledger has no audit sink: nothing may be recorded that cannot be audited")
	}
	ev["side"] = "delegation"
	return l.audit(ev)
}

// Grants lists the recorded grants, oldest first, for an operator's view.
func (l *Ledger) Grants() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	ids := make([]string, 0, len(l.grants))
	for id := range l.grants {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
