// Package daemon is the resident service: it owns the single-instance lock and
// runs the peer listener, the per-peer sync loops, the prober, the sweeper,
// the roster carrier and the local API.
package daemon

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"a2a/internal/auth"
	"a2a/internal/config"
	"a2a/internal/envelope"
	"a2a/internal/exchange"
	"a2a/internal/fsutil"
	"a2a/internal/identity"
	"a2a/internal/ids"
	"a2a/internal/pairmode"
	"a2a/internal/probe"
	"a2a/internal/roster"
	"a2a/internal/store"
)

// ErrConfig marks errors after which the service unit must not restart the
// daemon (exit 78, SPEC 9).
var ErrConfig = errors.New("configuration error")

// FaultDropSyncResponse is a test-only fault: the listener drops this many
// sync responses after committing their envelopes (used by T6).
const FaultDropSyncResponse = "A2A_FAULT_DROP_SYNC_RESPONSE"

// FaultThirdParty is a test-only fault (T5 negative control): with "1", the
// daemon opens one real TCP connection to FaultThirdPartyAddr shortly after
// first contact and closes it. The dial bypasses the connection tracker on
// purpose, like a rogue code path would; only a packet capture or the far end
// can see it.
const (
	FaultThirdParty     = "A2A_FAULT_THIRD_PARTY"
	FaultThirdPartyAddr = "A2A_FAULT_THIRD_PARTY_ADDR"
)

func (n *Node) armThirdPartyFault() {
	if os.Getenv(FaultThirdParty) != "1" {
		return
	}
	addr := os.Getenv(FaultThirdPartyAddr)
	if addr == "" {
		n.log.Warn("test fault requested without an address; ignored", "fault", "third_party_connection", "need", FaultThirdPartyAddr)
		return
	}
	n.log.Warn("test fault armed", "fault", "third_party_connection", "addr", addr)
	n.goLoop(func(ctx context.Context) {
		if !sleepUntil(ctx, n.firstAt.Add(time.Second)) {
			return
		}
		c, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			n.log.Warn("FAULT: third-party connection failed", "remote", addr, "err", err.Error())
			return
		}
		n.log.Warn("FAULT: third-party connection", "local", c.LocalAddr().String(), "remote", c.RemoteAddr().String())
		c.Close()
	})
}

// Node is one running daemon.
type Node struct {
	dataDir     string
	version     string
	cfg         *config.Config
	keys        *identity.Keys
	rs          *roster.Store
	st          *store.Store
	log         *slog.Logger
	verifier    *auth.Verifier
	start       time.Time
	firstAt     time.Time // first contact after start-up (random 0-30 s)
	incarnation string
	apiToken    string
	outSem      chan struct{}
	inSem       chan struct{}
	acceptMu    sync.Mutex
	faultDrop   atomic.Int64
	fatal       chan error
	conns       *connTracker
	blobs       *blobState
	xlog        *exchangeLog

	ctx   context.Context
	wg    sync.WaitGroup
	mu    sync.Mutex
	peers map[string]*peer
}

type peer struct {
	id     string
	wake   chan struct{}
	syncMu sync.Mutex
	cancel context.CancelFunc
	client *http.Client
	pin    string

	// guarded by Node.mu
	lastDialOK, lastDialFail, lastContact, lastSync time.Time
	lastRefused                                     time.Time // an endpoint answered but its service said no
	lastErr                                         string
	lastErrKind                                     string // kindUnreachable or kindRefused (endpoints.go)
	eps                                             map[string]*endpointState
	evKey                                           string // endpoint set the dial evidence belongs to
	evKeySet                                        bool
	failures                                        int
	notBefore                                       time.Time
	firstContactDone, firstSyncDone                 bool
	mode                                            pairmode.Mode
	modeReason                                      string
	modeSince                                       time.Time
	pendingAcks                                     []store.Answer
	peerRosterSeq                                   uint64
}

func cfgErr(err error) error { return fmt.Errorf("%w: %w", ErrConfig, err) }

// Run starts the daemon for dataDir and blocks until ctx is cancelled (nil
// return, exit 0) or a fatal condition (ErrConfig-wrapped, exit 78).
func Run(ctx context.Context, dataDir, version string, stderr io.Writer) error {
	cfg, err := config.Load(dataDir)
	if err != nil {
		return cfgErr(err)
	}
	if err := config.CheckLocal(dataDir, cfg); err != nil {
		return cfgErr(err)
	}
	lock, err := config.AcquireLock(filepath.Join(dataDir, "run", "daemon.lock"))
	if err != nil {
		return cfgErr(err)
	}
	defer lock.Release()

	lf, err := os.OpenFile(filepath.Join(dataDir, "log", "a2a.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return cfgErr(err)
	}
	defer lf.Close()
	logger := slog.New(slog.NewJSONHandler(io.MultiWriter(lf, stderr), &slog.HandlerOptions{Level: slog.LevelDebug}))

	keys, err := identity.Load(dataDir)
	if err != nil {
		return cfgErr(fmt.Errorf("keys: %w", err))
	}
	coord, err := identity.ParseSignKey(cfg.CoordinatorKey)
	if err != nil {
		return cfgErr(fmt.Errorf("pinned coordinator key: %w", err))
	}
	rs, err := roster.OpenStore(dataDir, coord)
	if err != nil {
		return cfgErr(err)
	}
	st, err := store.Open(dataDir)
	if err != nil {
		return cfgErr(fmt.Errorf("store: %w", err))
	}
	// A crash between the claim write and the row write of one commit leaves
	// a claim with no row. It is harmless at use, but tidy it up now.
	if removed := st.RepairClaims(time.Now()); removed > 0 {
		logger.Warn("removed idempotency claims whose message was never stored", "count", removed)
	}
	// Replay protection that survives a restart: nonces accepted by an earlier
	// run are loaded here, before the peer listener is started below.
	verifier, err := auth.NewDurableVerifier(cfg.NodeID, filepath.Join(dataDir, "state", "nonces"))
	if err != nil {
		return cfgErr(fmt.Errorf("replay protection state: %w", err))
	}
	n := &Node{
		dataDir: dataDir, version: version, cfg: cfg, keys: keys, rs: rs, st: st, log: logger,
		verifier: verifier, start: time.Now(), incarnation: ids.Random(8),
		outSem: make(chan struct{}, exchange.MaxOutboundSessions), inSem: make(chan struct{}, exchange.MaxInboundSessions),
		fatal: make(chan error, 4), peers: map[string]*peer{}, conns: newConnTracker(),
		blobs: newBlobState(), xlog: newExchangeLog(),
	}
	n.conns.log = logger
	if n.blobs.faultChunk >= 0 {
		logger.Warn("test fault armed", "fault", "corrupt_blob_chunk", "chunk", n.blobs.faultChunk)
	}
	if n.blobs.faultShort >= 0 {
		logger.Warn("test fault armed", "fault", "short_blob_chunk", "chunk", n.blobs.faultShort)
	}
	n.firstAt = n.start.Add(exchange.StartupJitter())
	if v, err := strconv.Atoi(os.Getenv(FaultDropSyncResponse)); err == nil && v > 0 {
		n.faultDrop.Store(int64(v))
		logger.Warn("test fault armed", "fault", "drop_sync_response_after_commit", "count", v)
	}
	n.scanIncoming()
	r, _ := rs.Current()
	if r == nil {
		return cfgErr(errors.New("no roster installed (a2a roster install <file>)"))
	}
	if _, ok := r.Lookup(cfg.NodeID); !ok {
		return cfgErr(fmt.Errorf("node %q is not in roster seq %d", cfg.NodeID, r.Seq))
	}
	// A roster accepted before the endpoint rule existed may hold an address
	// that is not an https origin. It still loads (so a corrected roster can be
	// installed over it) but such an address is never dialled.
	if err := roster.CheckEndpoints(r); err != nil {
		logger.Warn("the current roster has an address this version will not dial; install a corrected roster", "err", err.Error())
	}
	// Crash recovery: an attempt that was in flight when we stopped is retried.
	for _, o := range st.ListOut(func(o *store.OutRecord) bool { return o.State == envelope.InFlight }) {
		_ = st.UpdateOut(o.MsgID, func(o *store.OutRecord) error { o.SetState(envelope.Queued, "daemon restart"); return nil })
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	n.ctx = ctx

	apiSrv, err := n.startLocalAPI()
	if err != nil {
		return cfgErr(err)
	}
	var peerSrv *http.Server
	if cfg.Listen != "" {
		if peerSrv, err = n.startListener(); err != nil {
			apiSrv.Close()
			return cfgErr(err)
		}
	}
	logger.Info("daemon started", "node", cfg.NodeID, "version", version, "incarnation", n.incarnation,
		"listen", cfg.Listen, "api", cfg.APIAddr, "roster_seq", r.Seq, "first_contact_in", time.Until(n.firstAt).Round(time.Millisecond).String())

	n.ensurePeers()
	n.goLoop(n.sweeper)
	n.goLoop(n.housekeeping)
	n.goLoop(n.blobLoop)
	n.goLoop(n.pushLoop)
	n.armThirdPartyFault()

	var runErr error
	select {
	case <-ctx.Done():
		logger.Info("stop requested")
	case runErr = <-n.fatal:
		logger.Error("fatal", "err", runErr.Error())
		runErr = cfgErr(runErr)
	}
	cancel()
	sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer scancel()
	apiSrv.Shutdown(sctx)
	if peerSrv != nil {
		peerSrv.Shutdown(sctx)
	}
	done := make(chan struct{})
	go func() { n.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		logger.Warn("loops did not stop in time")
	}
	os.Remove(filepath.Join(dataDir, "run", "api.addr"))
	logger.Info("daemon stopped")
	return runErr
}

func (n *Node) goLoop(f func(ctx context.Context)) {
	n.wg.Add(1)
	go func() { defer n.wg.Done(); f(n.ctx) }()
}

// ensurePeers starts loops for roster peers and stops loops for removed ones.
func (n *Node) ensurePeers() {
	r, _ := n.rs.Current()
	want := map[string]bool{}
	for _, rn := range r.Nodes {
		if rn.ID != n.cfg.NodeID {
			want[rn.ID] = true
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for id, p := range n.peers {
		if !want[id] {
			p.cancel()
			delete(n.peers, id)
		}
	}
	for id := range want {
		if _, ok := n.peers[id]; ok {
			continue
		}
		pctx, cancel := context.WithCancel(n.ctx)
		p := &peer{id: id, wake: make(chan struct{}, 1), cancel: cancel}
		n.peers[id] = p
		n.wg.Add(2)
		go func() { defer n.wg.Done(); n.peerLoop(pctx, p) }()
		go func() { defer n.wg.Done(); n.probeLoop(pctx, p) }()
	}
}

func (n *Node) peer(id string) (*peer, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	p, ok := n.peers[id]
	return p, ok
}

func (n *Node) wakePeer(id string) {
	if p, ok := n.peer(id); ok {
		select {
		case p.wake <- struct{}{}:
		default:
		}
	}
}

// rosterNode returns a roster entry from the current roster.
func (n *Node) rosterNode(id string) (*roster.Node, bool) {
	r, _ := n.rs.Current()
	if r == nil {
		return nil, false
	}
	return r.Lookup(id)
}

func (n *Node) keyLookup(id string) (string, bool) {
	rn, ok := n.rosterNode(id)
	if !ok || id == n.cfg.NodeID {
		return "", false
	}
	return rn.SignKey, true
}

func (n *Node) signKey(id string) (ed25519.PublicKey, error) {
	rn, ok := n.rosterNode(id)
	if !ok {
		return nil, fmt.Errorf("node %q not in roster", id)
	}
	return identity.ParseSignKey(rn.SignKey)
}

func ageS(t, now time.Time) int64 {
	if t.IsZero() {
		return -1
	}
	return int64(now.Sub(t) / time.Second)
}

// evidenceLocked returns the pair-mode evidence for p. Caller holds n.mu.
func (n *Node) evidenceLocked(p *peer, now time.Time) pairmode.Evidence {
	var peerListens bool
	if rn, ok := n.rosterNode(p.id); ok {
		peerListens = len(rn.Listen) > 0
		// Evidence is only about the endpoints advertised now.
		n.syncEndpointsLocked(p, rn.Listen)
	}
	ev := pairmode.Evidence{PeerListens: peerListens, LastDialOKAgeS: ageS(p.lastDialOK, now),
		LastDialFailAgeS: ageS(p.lastDialFail, now), LastRefusedAgeS: ageS(p.lastRefused, now),
		LastContactAgeS: ageS(p.lastContact, now)}
	if self, ok := n.rosterNode(n.cfg.NodeID); ok {
		ev.SelfListens = len(self.Listen) > 0
	}
	return ev
}

// updateModeLocked recomputes p's mode and logs transitions. Caller holds n.mu.
func (n *Node) updateModeLocked(p *peer, now time.Time) pairmode.Mode {
	m, why := pairmode.Decide(n.evidenceLocked(p, now))
	if m != p.mode {
		n.log.Info("pair mode change", "peer", p.id, "from", string(p.mode), "to", string(m), "reason", why)
		p.mode, p.modeSince = m, now
	}
	p.modeReason = why
	return m
}

// Mode returns the current pair mode for a peer id.
func (n *Node) Mode(id string) pairmode.Mode {
	p, ok := n.peer(id)
	if !ok {
		return pairmode.NoPathDeclared
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.updateModeLocked(p, time.Now())
}

func (n *Node) dialOK(p *peer) {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	p.lastDialOK, p.firstContactDone, p.lastErr, p.lastErrKind = now, true, "", ""
	n.updateModeLocked(p, now)
}

// dialFailed records that no advertised endpoint could be reached at all.
func (n *Node) dialFailed(p *peer, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	p.lastDialFail, p.firstContactDone, p.lastErr, p.lastErrKind = now, true, err.Error(), kindUnreachable
	n.updateModeLocked(p, now)
}

// dialRefused records that an endpoint answered but its service said no
// (503, 401, a bad signature). The host is reachable, so this is kept apart
// from dialFailed and does not overwrite a recent success.
func (n *Node) dialRefused(p *peer, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	p.lastRefused, p.firstContactDone, p.lastErr, p.lastErrKind = now, true, err.Error(), kindRefused
	n.updateModeLocked(p, now)
}

// touchContact records an authenticated inbound request from a peer.
func (n *Node) touchContact(id string) {
	p, ok := n.peer(id)
	if !ok {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	first := p.lastContact.IsZero()
	p.lastContact = now
	n.updateModeLocked(p, now)
	if first {
		n.log.Info("first contact from peer", "peer", id)
	}
}

// syncFailed applies the per-peer backoff (SPEC 3); floor is a Retry-After.
func (n *Node) syncFailed(p *peer, err error, floor time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	d := exchange.Backoff(p.failures)
	if d < floor {
		d = floor
	}
	p.failures++
	p.notBefore = time.Now().Add(d)
	p.lastErr, p.lastErrKind = err.Error(), errorKind(err)
	// Per-retry detail at INFO; the one WARN per failure streak comes from
	// exchangeFailed (exchangelog.go).
	n.log.Info("sync failed", "peer", p.id, "err", err.Error(), "failures", p.failures, "retry_in", d.Round(time.Millisecond).String())
}

func (n *Node) syncSucceeded(p *peer, peerSeq uint64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	p.failures, p.notBefore = 0, time.Time{}
	p.lastSync, p.lastDialOK, p.firstContactDone, p.firstSyncDone, p.lastErr, p.lastErrKind = now, now, true, true, "", ""
	p.peerRosterSeq = peerSeq
	n.updateModeLocked(p, now)
}

// pendingCount counts envelopes waiting to leave for a peer.
func (n *Node) pendingCount(id string, includeInFlight bool) int {
	now := time.Now()
	return len(n.st.ListOut(func(o *store.OutRecord) bool {
		if o.Peer != id || !now.Before(o.Deadline) {
			return false
		}
		return o.State == envelope.Queued || o.State == envelope.WaitingPath || includeInFlight && o.State == envelope.InFlight
	}))
}

// dueCount counts envelopes for a peer that may be offered now: waiting, not
// past their deadline, and past any retry time the receiver's retry answer set.
// Without the last test a message waiting out its backoff would wake the sync
// loop every second for nothing.
func (n *Node) dueCount(id string, now time.Time) int {
	return len(n.st.ListOut(func(o *store.OutRecord) bool {
		return o.Peer == id && now.Before(o.Deadline) && !now.Before(o.NextAttempt) &&
			(o.State == envelope.Queued || o.State == envelope.WaitingPath)
	}))
}

// syncDue decides whether the initiator side should dial p now (SPEC 4).
func (n *Node) syncDue(p *peer, now time.Time) bool {
	n.mu.Lock()
	mode := n.updateModeLocked(p, now)
	nb, last, acks := p.notBefore, p.lastSync, len(p.pendingAcks)
	n.mu.Unlock()
	if now.Before(nb) {
		return false
	}
	switch mode {
	case pairmode.Duplex:
		return acks > 0 || n.dueCount(p.id, now) > 0 || now.Sub(last) >= pairmode.SafetySyncSec*time.Second
	case pairmode.IDial:
		return acks > 0 || n.dueCount(p.id, now) > 0 || now.Sub(last) >= pairmode.SyncIntervalSec*time.Second
	case pairmode.NoPathMeasured:
		// The path is believed broken; retry pending work on backoff only.
		return n.dueCount(p.id, now) > 0
	}
	return false // THEY_DIAL holds; NO_PATH_DECLARED never dials
}

func (n *Node) peerLoop(ctx context.Context, p *peer) {
	if !sleepUntil(ctx, n.firstAt) {
		return
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		if n.syncDue(p, time.Now()) {
			_ = n.syncOnce(ctx, p)
		}
		select {
		case <-ctx.Done():
			return
		case <-p.wake:
		case <-t.C:
		}
	}
}

// probeLoop probes a listening peer every 60 s on a fixed schedule.
func (n *Node) probeLoop(ctx context.Context, p *peer) {
	if !sleepUntil(ctx, n.firstAt) {
		return
	}
	t := time.NewTicker(probe.IntervalSec * time.Second)
	defer t.Stop()
	for {
		if rn, ok := n.rosterNode(p.id); ok && len(rn.Listen) > 0 {
			n.probeOnce(ctx, p)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func sleepUntil(ctx context.Context, t time.Time) bool {
	d := time.Until(t)
	if d <= 0 {
		return ctx.Err() == nil
	}
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// sweeper enforces deadlines and WAITING_PATH, once a second.
func (n *Node) sweeper(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	lastPurge := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := time.Now()
		for _, o := range n.st.ListOut(func(o *store.OutRecord) bool { return !o.State.Final() }) {
			id := o.MsgID
			switch {
			case now.After(o.Deadline) && o.State.Undelivered():
				n.setOut(id, envelope.FailedUndelivered, "deadline passed, never accepted")
				n.log.Error("message failed undelivered", "msg_id", id, "peer", o.Peer)
			case now.After(o.Deadline) && (o.State == envelope.Accepted || o.State == envelope.BlobWaiting) && !o.IsReceipt:
				n.setOut(id, envelope.Unprocessed, "deadline passed with no processed receipt")
				n.log.Warn("message unprocessed at deadline", "msg_id", id, "peer", o.Peer)
			case o.State == envelope.Queued || o.State == envelope.WaitingPath:
				m := n.Mode(o.Peer)
				if o.State == envelope.Queued && m == pairmode.NoPathMeasured {
					n.setOut(id, envelope.WaitingPath, "measured NO_PATH")
				} else if o.State == envelope.WaitingPath && m != pairmode.NoPathMeasured {
					n.setOut(id, envelope.Queued, "path is back: "+string(m))
					n.wakePeer(o.Peer)
				}
			}
		}
		for _, r := range n.st.ListIn(func(r *store.InRecord) bool {
			return (r.State == envelope.RxAccepted || r.State == envelope.RxAvailable || r.State == envelope.RxBlobWaiting) &&
				now.After(r.Deadline)
		}) {
			_ = n.st.UpdateIn(r.From, r.MsgID, func(r *store.InRecord) error {
				r.SetState(envelope.RxExpired, "deadline passed before ack")
				return nil
			})
			n.enqueueReceipt(r.From, r.MsgID, envelope.StageExpired, "unprocessed", "deadline passed before any agent took it")
		}
		if now.Sub(lastPurge) > time.Minute {
			n.st.Purge(now)
			lastPurge = now
		}
	}
}

func (n *Node) setOut(id string, s envelope.SenderState, why string) {
	_ = n.st.UpdateOut(id, func(o *store.OutRecord) error { o.SetState(s, why); return nil })
}

// housekeeping checks the data directory and the roster drop folder.
func (n *Node) housekeeping(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := config.CheckLocal(n.dataDir, n.cfg); err != nil {
			n.fatal <- err
			return
		}
		n.scanIncoming()
	}
}

// scanIncoming installs carried roster files from roster/incoming/.
func (n *Node) scanIncoming() {
	dir := n.rs.IncomingDir()
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		p := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		n.installRoster(raw, nil, "incoming/"+e.Name())
		os.Remove(p)
	}
}

func (n *Node) installRoster(raw []byte, fetch func(uint64) ([]byte, error), source string) {
	ok, err := n.rs.Install(raw, fetch)
	switch {
	case ok && errors.Is(err, roster.ErrNotDurable):
		// In effect, and what a restart will load, so act on it as on a
		// clean install; the warning says a crash may bring back the old one.
		n.log.Warn("roster installed, but its durability could not be confirmed", "source", source,
			"seq", n.rs.Seq(), "err", err.Error())
		if n.ctx != nil {
			n.ensurePeers()
		}
	case errors.Is(err, roster.ErrFork):
		n.log.Error("ROSTER_FORK", "source", source, "err", err.Error())
	case errors.Is(err, roster.ErrBaseMoved):
		// Other installs kept winning the race; the next probe offers it again.
		n.log.Warn("roster install deferred", "source", source, "err", err.Error())
	case err != nil:
		n.log.Warn("roster refused", "source", source, "err", err.Error())
	case ok:
		n.log.Info("roster installed", "source", source, "seq", n.rs.Seq())
		if n.ctx != nil {
			n.ensurePeers()
		}
	}
}

// writeRunFiles publishes the local API address and token.
func (n *Node) writeRunFiles(addr net.Addr) error {
	tokPath := filepath.Join(n.dataDir, "run", "api.token")
	tok, err := os.ReadFile(tokPath)
	if err != nil || len(tok) < 32 {
		tok = []byte(ids.Random(32))
		if err := fsutil.WriteFileAtomic(tokPath, append(tok, '\n'), 0o640); err != nil {
			return err
		}
	}
	n.apiToken = string(trimNL(tok))
	return fsutil.WriteFileAtomic(filepath.Join(n.dataDir, "run", "api.addr"), []byte(addr.String()+"\n"), 0o644)
}

func trimNL(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}
