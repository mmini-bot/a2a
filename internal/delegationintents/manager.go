package delegationintents

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

const (
	// LateEvidenceRetention is the default outbox retention after the
	// protected deadline (design 8.4: 30 days).
	LateEvidenceRetention = 30 * 24 * time.Hour
	// MaxEvidence is the number of additional verified receipts a final row
	// holds beyond the original delivery result.
	MaxEvidence = 8
)

var (
	ErrStorageIntegrityFailure = errors.New("storage_integrity_failure")
	ErrConflictPublication     = errors.New("conflict_publication_pending")
	ErrNotRetryable            = errors.New("intent_not_retryable")
	ErrAbandonWindow           = errors.New("abandon_window")
	ErrConflict                = delegationadminaudit.ErrConflict
	ErrNoChange                = errors.New("no change")
)

// Options configures the live or offline intent manager.
type Options struct {
	DataDir string
	NodeID  string
	NodeKey ed25519.PrivateKey
	Journal *Store
	Outbox  *store.Store
	Roster  *roster.Roster
	Policy  *delegationpolicy.Policy
	// PolicyAt reports S's held policy digest at seq when available.
	PolicyAt func(seq uint64) (string, bool)
	// Now returns the synchronized local time used for resolution timing and
	// the abandonment window. Nil uses the OS clock reader.
	Now    func() (time.Time, error)
	Logger *slog.Logger
	// OnDurable is called after a confirming retry clears an evidence marker,
	// with the evidence lock released.
	OnDurable func(msgID string)
	// LateEvidenceRetention overrides the default retention (tests).
	LateEvidenceRetention time.Duration
	// RetryInterval overrides the evidence retry worker interval (tests).
	RetryInterval time.Duration
}

// Manager owns the intent state machine, evidence locks and reconciliation
// over one journal/outbox pair.
type Manager struct {
	dataDir       string
	nodeID        string
	nodeKey       ed25519.PrivateKey
	pub           ed25519.PublicKey
	journal       *Store
	outbox        *store.Store
	ownsJournal   bool
	ownsOutbox    bool
	roster        *roster.Roster
	policy        *delegationpolicy.Policy
	policyAt      func(seq uint64) (string, bool)
	nowFn         func() (time.Time, error)
	log           *slog.Logger
	onDurable     func(msgID string)
	lateRetention time.Duration
	retryInterval time.Duration
	workerMu      sync.Mutex
	workerCancel  context.CancelFunc
	workerDone    chan struct{}

	intentMu   sync.Mutex
	evidenceMu sync.Mutex
	rowLocks   map[string]*rowLock
	unsynced   map[string][]unsyncedMarker
	gen        uint64
	reqLocks   map[string]*keyedMutex
	logicalLk  map[string]*keyedMutex
	keyLockMu  sync.Mutex

	// Test-only synchronization seams. Nil outside tests. They let a test
	// prove lock ordering and retry-generation capture deterministically
	// instead of relying on sleeps.
	hookMu            sync.Mutex
	testRowWait       func(msgID string)
	testRetryCaptured func(msgID string, gens []uint64)
}

// rowLock is a mutex with a test-only wait hook. The hook runs while another
// holder still owns the lock and before this acquisition waits, so a test can
// synchronize with the contended acquisition without polling.
type rowLock struct {
	m    *Manager
	id   string
	mu   sync.Mutex
	cond *sync.Cond
	held bool
}

func newRowLock(m *Manager, id string) *rowLock {
	l := &rowLock{m: m, id: id}
	l.cond = sync.NewCond(&l.mu)
	return l
}

func (l *rowLock) Lock() {
	l.mu.Lock()
	if l.held {
		l.m.runTestRowWait(l.id)
		for l.held {
			l.cond.Wait()
		}
	}
	l.held = true
	l.mu.Unlock()
}

func (l *rowLock) Unlock() {
	l.mu.Lock()
	if !l.held {
		l.mu.Unlock()
		panic("rowLock: unlock of unlocked lock")
	}
	l.held = false
	l.cond.Signal()
	l.mu.Unlock()
}

func (m *Manager) setTestRowWait(fn func(msgID string)) {
	m.hookMu.Lock()
	m.testRowWait = fn
	m.hookMu.Unlock()
}

func (m *Manager) setTestRetryCaptured(fn func(msgID string, gens []uint64)) {
	m.hookMu.Lock()
	m.testRetryCaptured = fn
	m.hookMu.Unlock()
}

func (m *Manager) runTestRowWait(msgID string) {
	m.hookMu.Lock()
	fn := m.testRowWait
	m.hookMu.Unlock()
	if fn != nil {
		fn(msgID)
	}
}

func (m *Manager) runTestRetryCaptured(msgID string, markers []unsyncedMarker) {
	gens := make([]uint64, len(markers))
	for i, mk := range markers {
		gens[i] = mk.Gen
	}
	m.hookMu.Lock()
	fn := m.testRetryCaptured
	m.hookMu.Unlock()
	if fn != nil {
		fn(msgID, gens)
	}
}

type unsyncedMarker struct {
	Gen     uint64
	Seq     int
	Durable *store.OutRecord
}

type keyedMutex struct {
	mu   sync.Mutex
	refs int
}

// OpenManager opens or adopts the intent journal and sender outbox.
func OpenManager(opts Options) (*Manager, error) {
	if opts.DataDir == "" || !identityValidNode(opts.NodeID) || len(opts.NodeKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: manager options", ErrInvalid)
	}
	m := &Manager{
		dataDir: opts.DataDir, nodeID: opts.NodeID, nodeKey: opts.NodeKey,
		pub:     opts.NodeKey.Public().(ed25519.PublicKey),
		journal: opts.Journal, outbox: opts.Outbox, roster: opts.Roster,
		policy: opts.Policy, policyAt: opts.PolicyAt, nowFn: opts.Now,
		log: opts.Logger, onDurable: opts.OnDurable,
		lateRetention: opts.LateEvidenceRetention, retryInterval: opts.RetryInterval,
		rowLocks: map[string]*rowLock{}, unsynced: map[string][]unsyncedMarker{},
		reqLocks: map[string]*keyedMutex{}, logicalLk: map[string]*keyedMutex{},
	}
	if m.lateRetention <= 0 {
		m.lateRetention = LateEvidenceRetention
	}
	if m.log == nil {
		m.log = slog.Default()
	}
	if m.journal == nil {
		j, err := OpenStore(stateDir(opts.DataDir, "delegation-intents"),
			protectedFile(opts.DataDir, "delegation-intents.head"), opts.NodeKey)
		if err != nil {
			return nil, err
		}
		m.journal = j
		m.ownsJournal = true
	}
	if m.outbox == nil {
		st, err := store.Open(opts.DataDir)
		if err != nil {
			m.Close()
			return nil, err
		}
		m.outbox = st
		m.ownsOutbox = true
	}
	return m, nil
}

func identityValidNode(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return s[0] != '-' && s[len(s)-1] != '-'
}

func (m *Manager) Close() error {
	var errs []error
	m.stopRetryWorker()
	if m.ownsOutbox && m.outbox != nil {
		// The store has no Close; the owned journal is closed below.
		m.ownsOutbox = false
	}
	if m.ownsJournal && m.journal != nil {
		errs = append(errs, m.journal.Close())
		m.ownsJournal = false
	}
	return errors.Join(errs...)
}

// StartRetryWorker starts the sender-owned evidence retry worker. It is
// idempotent and stops on ctx cancellation or Manager.Close.
func (m *Manager) StartRetryWorker(ctx context.Context) {
	if m == nil || ctx == nil {
		return
	}
	m.workerMu.Lock()
	if m.workerCancel != nil {
		m.workerMu.Unlock()
		return
	}
	wctx, cancel := context.WithCancel(ctx)
	m.workerCancel = cancel
	done := make(chan struct{})
	m.workerDone = done
	interval := m.retryInterval
	if interval <= 0 {
		interval = 100 * time.Millisecond
	}
	m.workerMu.Unlock()
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-wctx.Done():
				return
			case <-ticker.C:
				cleared, err := m.retryUnsyncedCore()
				if err != nil && !errors.Is(err, store.ErrNotDurable) {
					m.logWarn("evidence retry worker", "err", err.Error())
				}
				for _, msgID := range cleared {
					m.notifyEvidenceDurable(msgID)
				}
			}
		}
	}()
}

func (m *Manager) stopRetryWorker() {
	m.workerMu.Lock()
	cancel := m.workerCancel
	done := m.workerDone
	m.workerCancel = nil
	m.workerDone = nil
	m.workerMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func (m *Manager) notifyEvidenceDurable(msgID string) {
	if m.onDurable != nil {
		m.onDurable(msgID)
		return
	}
	if _, err := m.ReconcileRow(msgID); err != nil {
		m.logWarn("evidence reconciliation", "msg_id", msgID, "err", err.Error())
	}
	if _, err := m.ReconcileEvidence(); err != nil {
		m.logWarn("evidence pass after retry", "msg_id", msgID, "err", err.Error())
	}
}

// Journal exposes the underlying journal (daemon/tests).
func (m *Manager) Journal() *Store { return m.journal }

// Outbox exposes the underlying outbox store.
func (m *Manager) Outbox() *store.Store { return m.outbox }

// SetPolicyAttestation sets the local policy history hook used by resolve.
func (m *Manager) SetPolicyAt(fn func(seq uint64) (string, bool)) { m.policyAt = fn }

// SetRoster sets the roster used to verify receiver attestations.
func (m *Manager) SetRoster(r *roster.Roster) { m.roster = r }

// SetOnDurable sets the callback invoked after a confirming retry clears a
// marker.
func (m *Manager) SetOnDurable(fn func(msgID string)) { m.onDurable = fn }

// Now returns the synchronized time used by protections. It fails closed when
// the OS clock reader is unsynchronized.
func (m *Manager) Now() (time.Time, error) {
	if m.nowFn != nil {
		t, err := m.nowFn()
		if err != nil {
			return time.Time{}, err
		}
		if t.IsZero() {
			return time.Time{}, fmt.Errorf("%w: zero time", delegationclock.ErrUnsynchronized)
		}
		return t.UTC(), nil
	}
	tt, err := delegationclock.SampleOSClock(delegationclock.MaxUncertainty)
	if err != nil {
		return time.Time{}, err
	}
	return tt.Now.UTC(), nil
}

// LockRequestAndLogical acquires the request-id lock then the logical digest
// lock (8.2 step 2). The returned function releases both.
func (m *Manager) LockRequestAndLogical(requestID, logical string) func() {
	rl := m.getKeyLock(m.reqLocks, requestID)
	rl.mu.Lock()
	if logical == "" {
		return func() { m.releaseKeyLock(m.reqLocks, requestID) }
	}
	ll := m.getKeyLock(m.logicalLk, logical)
	ll.mu.Lock()
	return func() {
		m.releaseKeyLock(m.logicalLk, logical)
		m.releaseKeyLock(m.reqLocks, requestID)
	}
}

func (m *Manager) getKeyLock(mp map[string]*keyedMutex, key string) *keyedMutex {
	m.keyLockMu.Lock()
	defer m.keyLockMu.Unlock()
	km := mp[key]
	if km == nil {
		km = &keyedMutex{}
		mp[key] = km
	}
	km.refs++
	return km
}

func (m *Manager) releaseKeyLock(mp map[string]*keyedMutex, key string) {
	m.keyLockMu.Lock()
	defer m.keyLockMu.Unlock()
	km := mp[key]
	if km == nil {
		return
	}
	km.mu.Unlock()
	km.refs--
	if km.refs == 0 {
		delete(mp, key)
	}
}

func cloneRow(r *store.OutRecord) *store.OutRecord {
	if r == nil {
		return nil
	}
	c := *r
	if r.Protected != nil {
		b := *r.Protected
		c.Protected = &b
	}
	c.Envelope = append([]byte(nil), r.Envelope...)
	c.Receipts = append([]json.RawMessage(nil), r.Receipts...)
	for i := range r.Receipts {
		c.Receipts[i] = append(json.RawMessage(nil), r.Receipts[i]...)
	}
	c.Evidence = append([]json.RawMessage(nil), r.Evidence...)
	for i := range r.Evidence {
		c.Evidence[i] = append(json.RawMessage(nil), r.Evidence[i]...)
	}
	c.History = append([]store.Transition(nil), r.History...)
	c.ReceiptStages = append([]string(nil), r.ReceiptStages...)
	c.BlobHashes = append([]string(nil), r.BlobHashes...)
	return &c
}

func rowEvidenceSeq(r *store.OutRecord) int {
	if r == nil {
		return 0
	}
	return len(r.Receipts) + len(r.Evidence)
}

func (m *Manager) rowLock(msgID string) *rowLock {
	m.evidenceMu.Lock()
	defer m.evidenceMu.Unlock()
	l := m.rowLocks[msgID]
	if l == nil {
		l = newRowLock(m, msgID)
		m.rowLocks[msgID] = l
	}
	return l
}

// UpdateProtectedRow serializes one full-row write under the per-row evidence
// lock, registers ErrNotDurable in evidenceUnsynced, retries with SyncOut, and
// clears covered markers on a later successful write. It returns whether a
// marker was cleared (reconciliation must run after the lock is released).
func (m *Manager) UpdateProtectedRow(msgID string, fn func(*store.OutRecord) error) (bool, error) {
	l := m.rowLock(msgID)
	l.Lock()
	cleared, err, notify := m.updateProtectedRowLocked(msgID, fn)
	l.Unlock()
	if notify && m.onDurable != nil {
		m.onDurable(msgID)
	}
	return cleared, err
}

func (m *Manager) updateProtectedRowLocked(msgID string, fn func(*store.OutRecord) error) (cleared bool, err error, notify bool) {
	before, _ := m.outbox.GetOut(msgID)
	var pre *store.OutRecord
	err = m.outbox.UpdateOutDurable(msgID, func(r *store.OutRecord) error {
		pre = cloneRow(r)
		return fn(r)
	})
	if errors.Is(err, ErrNoChange) {
		return false, nil, false
	}
	if err != nil && !errors.Is(err, store.ErrNotDurable) {
		return false, err, false
	}
	after, _ := m.outbox.GetOut(msgID)
	newSeq := rowEvidenceSeq(after)
	if errors.Is(err, store.ErrNotDurable) {
		durable := pre
		if durable == nil {
			durable = before
		}
		m.evidenceMu.Lock()
		m.gen++
		gen := m.gen
		m.unsynced[msgID] = append(m.unsynced[msgID], unsyncedMarker{Gen: gen, Seq: newSeq, Durable: cloneRow(durable)})
		m.evidenceMu.Unlock()
		// The retry loop rewrites the complete row with SyncOut. A stale
		// retry must not clear a newer marker, so only the matching
		// generation is removed.
		for i := 0; i < 3; i++ {
			if serr := m.outbox.SyncOut(msgID); serr == nil {
				m.evidenceMu.Lock()
				removed := m.removeMarkerGenLocked(msgID, gen)
				m.evidenceMu.Unlock()
				if removed {
					cleared = true
					notify = true
				}
				break
			}
			time.Sleep(time.Millisecond)
		}
		return cleared, nil, notify
	}
	// Successful full-row write persists the complete row and clears every
	// marker whose sequence it covers.
	m.evidenceMu.Lock()
	removed := m.clearCoveredLocked(msgID, newSeq)
	m.evidenceMu.Unlock()
	if removed > 0 {
		cleared = true
		notify = true
	}
	return cleared, nil, notify
}

func (m *Manager) removeMarkerGenLocked(msgID string, gen uint64) bool {
	list := m.unsynced[msgID]
	for i, mk := range list {
		if mk.Gen == gen {
			list = append(list[:i], list[i+1:]...)
			if len(list) == 0 {
				delete(m.unsynced, msgID)
			} else {
				m.unsynced[msgID] = list
			}
			return true
		}
	}
	return false
}

func (m *Manager) clearCoveredLocked(msgID string, seq int) int {
	list := m.unsynced[msgID]
	if len(list) == 0 {
		return 0
	}
	kept := list[:0]
	removed := 0
	for _, mk := range list {
		if mk.Seq <= seq {
			removed++
			continue
		}
		kept = append(kept, mk)
	}
	if len(kept) == 0 {
		delete(m.unsynced, msgID)
	} else {
		m.unsynced[msgID] = kept
	}
	return removed
}

// RetryUnsynced rewrites every marked row with SyncOut and clears matching
// markers. It is safe to call concurrently with writers and E. On success it
// notifies durability with the evidence locks released.
func (m *Manager) RetryUnsynced() (clearedAny bool, err error) {
	cleared, err := m.retryUnsyncedCore()
	if len(cleared) > 0 {
		clearedAny = true
	}
	for _, msgID := range cleared {
		if m.onDurable != nil {
			m.onDurable(msgID)
		}
	}
	return clearedAny, err
}

// retryUnsyncedCore does the SyncOut rewrites and marker-generation removals,
// returning the ids whose markers were actually cleared. All evidence/row
// locks are released before returning.
func (m *Manager) retryUnsyncedCore() (clearedIDs []string, err error) {
	m.evidenceMu.Lock()
	ids := make([]string, 0, len(m.unsynced))
	for id := range m.unsynced {
		ids = append(ids, id)
	}
	m.evidenceMu.Unlock()
	for _, msgID := range ids {
		l := m.rowLock(msgID)
		m.evidenceMu.Lock()
		markers := append([]unsyncedMarker(nil), m.unsynced[msgID]...)
		m.evidenceMu.Unlock()
		if len(markers) == 0 {
			continue
		}
		// Snapshot the failed generations before taking the row lock. A
		// newer write may clear or replace markers while this retry waits;
		// only the snapshotted generations it confirms may be removed.
		m.runTestRetryCaptured(msgID, markers)
		l.Lock()
		cleared := false
		var firstErr error
		for _, mk := range markers {
			if serr := m.outbox.SyncOut(msgID); serr != nil {
				if firstErr == nil {
					firstErr = serr
				}
				continue
			}
			m.evidenceMu.Lock()
			if m.removeMarkerGenLocked(msgID, mk.Gen) {
				cleared = true
			}
			m.evidenceMu.Unlock()
		}
		l.Unlock()
		if cleared {
			clearedIDs = append(clearedIDs, msgID)
		}
		if firstErr != nil && err == nil && !errors.Is(firstErr, store.ErrNotDurable) {
			err = firstErr
		}
	}
	return clearedIDs, err
}

// HasUnsynced reports whether a row has an unconfirmed evidence write.
func (m *Manager) HasUnsynced(msgID string) bool {
	m.evidenceMu.Lock()
	defer m.evidenceMu.Unlock()
	return len(m.unsynced[msgID]) > 0
}

// durableRowLocked returns the row as last proven durable. Caller holds the
// row's evidence lock.
func (m *Manager) durableRowLocked(msgID string) (*store.OutRecord, bool) {
	m.evidenceMu.Lock()
	markers := append([]unsyncedMarker(nil), m.unsynced[msgID]...)
	m.evidenceMu.Unlock()
	if len(markers) > 0 {
		best := markers[0]
		for _, mk := range markers[1:] {
			if mk.Gen < best.Gen {
				best = mk
			}
		}
		if best.Durable == nil {
			return nil, false
		}
		return cloneRow(best.Durable), true
	}
	r, ok := m.outbox.GetOut(msgID)
	if !ok {
		return nil, false
	}
	return r, true
}

// RowEvidenceSeq returns the current evidence sequence under the row lock.
func (m *Manager) RowEvidenceSeq(msgID string) int {
	l := m.rowLock(msgID)
	l.Lock()
	defer l.Unlock()
	r, ok := m.durableRowLocked(msgID)
	if !ok {
		return 0
	}
	return rowEvidenceSeq(r)
}

// ReceiptDigest returns the digest of raw receiver-signed receipt bytes.
func ReceiptDigest(raw []byte) string { return digestBytes(raw) }

// Status is the protected status response (design 8.7). It carries only
// state, attempt, identifiers, digests, credential reference and deadline.
type Status struct {
	RequestID                string `json:"request_id"`
	MsgID                    string `json:"msg_id,omitempty"`
	RuleID                   string `json:"rule_id,omitempty"`
	State                    string `json:"state"`
	Attempt                  int    `json:"attempt"`
	ActionDigest             string `json:"action_digest,omitempty"`
	LogicalDigest            string `json:"logical_digest,omitempty"`
	CredentialID             string `json:"credential_id,omitempty"`
	CredentialDigest         string `json:"credential_digest,omitempty"`
	ReceiptDigest            string `json:"receipt_digest,omitempty"`
	AttestationDigest        string `json:"attestation_digest,omitempty"`
	AttestationRequestDigest string `json:"attestation_request_digest,omitempty"`
	Deadline                 string `json:"deadline,omitempty"`
}

// StatusOf renders one intent status.
func StatusOf(i *Intent) Status {
	if i == nil {
		return Status{}
	}
	return Status{
		RequestID: i.RequestID, MsgID: i.MsgID, RuleID: i.RuleID,
		State: i.State, Attempt: i.Attempt, ActionDigest: i.ActionDigest,
		LogicalDigest: i.LogicalDigest, CredentialID: i.CredentialID,
		CredentialDigest: i.CredentialDigest, ReceiptDigest: i.ReceiptDigest,
		AttestationDigest: i.AttestationDigest, AttestationRequestDigest: i.AttestationRequestDigest,
		Deadline: i.Deadline,
	}
}

// LookupByRequestID returns the intent status for requestID.
func (m *Manager) LookupByRequestID(requestID string) (*Intent, error) {
	return m.journal.Intent(requestID)
}

// LookupByMsgID returns the intent status for msgID.
func (m *Manager) LookupByMsgID(msgID string) (*Intent, error) {
	all, err := m.journal.Intents()
	if err != nil {
		return nil, err
	}
	for _, i := range all {
		if i.MsgID == msgID {
			return i, nil
		}
	}
	return nil, nil
}

// lastEntryDigest returns the digest of the journal's latest entry.
func (m *Manager) lastEntryDigest() (string, error) {
	entries, err := m.journal.Entries()
	if err != nil {
		return "", err
	}
	if len(entries) == 0 {
		return GenesisDigest, nil
	}
	return EntryDigest(entries[len(entries)-1])
}

func (m *Manager) logWarn(msg string, args ...any) {
	if m.log != nil {
		m.log.Warn(msg, args...)
	}
}

// PurgeAllowed is the outbox purge gate for protected rows (design 8.4).
func (m *Manager) PurgeAllowed(r *store.OutRecord, now time.Time) bool {
	if r == nil || !r.StoredProtected() {
		return false
	}
	if now.Sub(r.Deadline) <= m.lateRetention {
		return false
	}
	if m.HasUnsynced(r.MsgID) {
		return false
	}
	intent, err := m.journal.Intent(r.IdempotencyKey)
	if err != nil || intent == nil || !IsFinalState(intent.State) {
		return false
	}
	// Every durable receipt digest on the row must already be named in the
	// journal (E has nothing outstanding for it).
	for _, raw := range append(append([]json.RawMessage(nil), r.Receipts...), r.Evidence...) {
		if !intent.Named[ReceiptDigest(raw)] {
			return false
		}
	}
	if intent.State == StateConflict || intent.State == StateConflictClosed {
		ok, err := m.conflictEventsPublished(intent)
		if err != nil || !ok {
			return false
		}
	}
	return true
}

// GetRow returns the durable view of a row under its evidence lock.
func (m *Manager) GetRow(msgID string) (*store.OutRecord, bool) {
	l := m.rowLock(msgID)
	l.Lock()
	defer l.Unlock()
	return m.durableRowLocked(msgID)
}

// ConflictEventsPublished reports whether every conflict entry of intent has
// its integrity_failure event in the admin audit stream.
func (m *Manager) conflictEventsPublished(intent *Intent) (bool, error) {
	if intent == nil {
		return true, nil
	}
	entries, err := m.journal.Entries()
	if err != nil {
		return false, err
	}
	var wanted []*delegationadminaudit.Event
	for _, e := range entries {
		if e.Kind != KindConflict || !entryIsTyped(e) {
			continue
		}
		var p conflictPayload
		if err := jsonUnmarshalJCS(e.Payload, &p); err != nil {
			return false, err
		}
		if p.RequestID != intent.RequestID {
			continue
		}
		ev, _, _, err := ConflictEntryEvent(e.Payload, m.pub)
		if err != nil {
			return false, err
		}
		wanted = append(wanted, ev)
	}
	if len(wanted) == 0 {
		return true, nil
	}
	stream, err := m.openAdminRead()
	if err != nil {
		return false, err
	}
	defer stream.Close()
	for _, ev := range wanted {
		d, err := ev.Digest()
		if err != nil {
			return false, err
		}
		have, found, err := stream.LookupDigest(ev.EventID)
		if err != nil {
			return false, err
		}
		if !found || have != d {
			return false, nil
		}
	}
	return true, nil
}

func (m *Manager) openAdminRead() (*delegationadminaudit.Stream, error) {
	// Live evidence publication and publication checks must never advance a
	// lagging admin audit checkpoint: a journal ahead of its checkpoint is
	// ordered recovery evidence (section 5.2 / 8.4). Only the recovery paths
	// in delegationrecovery use the recovery-capable Open.
	return delegationadminaudit.OpenNoRecovery(
		stateDir(m.dataDir, "delegation-admin-audit"),
		protectedFile(m.dataDir, "delegation-admin-audit.head"), m.nodeKey)
}

func stateDir(dataDir, name string) string {
	return filepath.Join(dataDir, "state", name)
}
func protectedFile(dataDir, name string) string {
	return filepath.Join(dataDir, "protected", name)
}

func jsonUnmarshalJCS(raw []byte, dst any) error {
	if err := jcs.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("%w: typed payload", ErrCorrupt)
	}
	return nil
}
