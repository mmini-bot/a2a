package daemon

// Tests for review finding 13 (reachability latches). They build two real
// daemon nodes in one process, with real TLS listeners and signed rosters, and
// drive the same code the daemon loops drive: probeOnce, syncOnce, call,
// callOnce, dialOK, dialFailed, and pairmode.Decide. The loops themselves are
// parked (first contact is set an hour away) so a test steps probe rounds by
// hand instead of waiting 60 s per round.

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/pairmode"
	"github.com/mmini-bot/a2a/internal/probe"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// recoveryBoundSec is how long a pair may take to return to DUPLEX after a
// working endpoint appears in the roster, with no restart of either node.
//
// Why this number: SPEC 3 fixes the probe schedule at probe.IntervalSec and
// forbids early retries, so the first probe after the roster change is the
// earliest chance and must already use the new endpoint (it has no failure
// history, so no backoff can apply to it). One more interval is allowed so the
// peer's own probe can refresh its contact evidence. Two intervals stay below
// pairmode.ContactFreshSec, the point at which contact evidence goes stale.
const recoveryBoundSec = 2 * probe.IntervalSec

// recoveryBoundRounds is recoveryBoundSec expressed in probe rounds. A round
// is one probe from each node to the other, which is what one 60 s tick of the
// two probe loops does.
const recoveryBoundRounds = recoveryBoundSec / probe.IntervalSec

// reachNode is one in-process daemon node.
type reachNode struct {
	*Node
	listen string // host:port the real peer listener binds
	pub    roster.Node
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// newReachNode creates a node with its own data directory, keys and real TLS
// listener. Its peer loops stay parked; tests call probeOnce and syncOnce.
func newReachNode(t *testing.T, id, coordPub string) *reachNode {
	t.Helper()
	return newReachNodeWith(t, id, coordPub, true)
}

// newReachNodeWith is newReachNode with a choice of listening. A node that
// does not listen has no peer listener at all and an empty listen address.
func newReachNodeWith(t *testing.T, id, coordPub string, listening bool) *reachNode {
	t.Helper()
	dir := t.TempDir()
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	var listen, advertise string
	if listening {
		listen = freeAddr(t)
		advertise = "https://" + listen
	}
	cfg := &config.Config{NodeID: id, Listen: listen, Advertise: advertise,
		APIAddr: "127.0.0.1:0", CoordinatorKey: coordPub}
	if err := config.Init(dir, cfg); err != nil {
		t.Fatal(err)
	}
	keys, err := identity.Init(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	coord, err := identity.ParseSignKey(coordPub)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(dir, roster.Keyring{Captain: coord})
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{
		dataDir: dir, version: "test", cfg: cfg, keys: keys, rs: rs, st: st,
		log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		verifier: auth.NewVerifier(id), start: time.Now(), firstAt: time.Now().Add(time.Hour),
		incarnation: id + "-test",
		outSem:      make(chan struct{}, exchange.MaxOutboundSessions),
		inSem:       make(chan struct{}, exchange.MaxInboundSessions),
		fatal:       make(chan error, 4), peers: map[string]*peer{}, conns: newConnTracker(),
		blobs: newBlobState(), xlog: newExchangeLog(),
	}
	n.attach = nodeAttachPolicy(n.log)
	ctx, cancel := context.WithCancel(context.Background())
	n.ctx = ctx
	var srv *http.Server
	if listening {
		var err error
		if srv, err = n.startListener(); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		cancel()
		if srv != nil {
			srv.Close()
		}
		n.wg.Wait()
	})
	pub := keys.Public()
	return &reachNode{Node: n, listen: listen,
		pub: roster.Node{ID: pub.ID, SignKey: pub.SignKey, EncKey: pub.EncKey, TLSSPKI: pub.TLSSPKI}}
}

// fakeEndpoint is a small HTTPS listener that answers every request with a
// fixed status. It presents the given node's TLS certificate so the roster's
// SPKI pin accepts it, which makes it look like a real but misbehaving
// listener of that node.
type fakeEndpoint struct {
	URL  string
	hits atomic.Int64
}

func newFakeEndpoint(t *testing.T, as *reachNode, status int, retryAfter string) *fakeEndpoint {
	t.Helper()
	f := &fakeEndpoint{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		http.Error(w, http.StatusText(status), status)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{as.keys.TLS}, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	f.URL = srv.URL
	return f
}

// nothingListening returns an https URL on a loopback port where nothing
// listens, so every dial is refused at once.
func nothingListening(t *testing.T) string { return "https://" + freeAddr(t) }

// rosterSigner signs successive roster versions with one coordinator key.
type rosterSigner struct {
	t    *testing.T
	sk   ed25519.PrivateKey
	pub  string
	prev []byte
}

func newRosterSigner(t *testing.T) *rosterSigner {
	t.Helper()
	path := filepath.Join(t.TempDir(), "coordinator.key")
	pub, err := identity.GenerateCoordinatorKey(path)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := identity.LoadEd25519(path)
	if err != nil {
		t.Fatal(err)
	}
	return &rosterSigner{t: t, sk: sk, pub: pub}
}

// publish signs the next roster version and installs it on every node.
func (s *rosterSigner) publish(nodes []roster.Node, on ...*reachNode) {
	s.t.Helper()
	raw, err := roster.SignV1(&roster.Roster{Nodes: nodes}, s.sk, s.prev, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	s.prev = raw
	for _, n := range on {
		if n.rs.Seq() == 0 {
			// The node has never held a roster: it is presented as one that
			// has been running since before the v1 rule, because a node with
			// no roster refuses a v1 roster (batch eleven, item 1).
			seedRoster(s.t, n, raw)
			n.ensurePeers()
			continue
		}
		if ok, err := n.rs.Install(raw, nil); err != nil || !ok {
			s.t.Fatalf("%s: roster install: ok=%v err=%v", n.cfg.NodeID, ok, err)
		}
		n.ensurePeers()
	}
}

// seedRoster writes raw as the roster a node already holds and reopens its
// store over it: the state of a node that has been running, which is the only
// way a v1 roster can be present on a node now that a fresh node refuses one.
func seedRoster(t *testing.T, n *reachNode, raw []byte) {
	t.Helper()
	r, err := roster.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(n.dataDir, "roster")
	if err := os.MkdirAll(filepath.Join(dir, "history"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "history", fmt.Sprintf("%06d.json", r.Seq)), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "current.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	kr, err := n.cfg.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	st, err := roster.OpenStore(n.dataDir, kr)
	if err != nil {
		t.Fatal(err)
	}
	n.rs = st
}

func withListen(n roster.Node, listen ...string) roster.Node {
	n.Listen = listen
	return n
}

// observedMode returns the pair mode the node itself reports for a peer and
// checks that it is exactly what pairmode.Decide gives for the node's own
// recorded evidence, so the test asserts the real decision path.
func observedMode(t *testing.T, n *reachNode, peerID string) (pairmode.Mode, pairmode.Evidence) {
	t.Helper()
	p, ok := n.peer(peerID)
	if !ok {
		t.Fatalf("%s has no peer %s", n.cfg.NodeID, peerID)
	}
	n.mu.Lock()
	ev := n.evidenceLocked(p, time.Now())
	n.mu.Unlock()
	want, _ := pairmode.Decide(ev)
	got := n.Mode(peerID)
	if got != want {
		t.Fatalf("%s: Mode(%s)=%s but pairmode.Decide on its evidence says %s (evidence %+v)",
			n.cfg.NodeID, peerID, got, want, ev)
	}
	return got, ev
}

// contactAt returns when n last received an authenticated request from the peer.
func contactAt(n *reachNode, peerID string) time.Time {
	p, ok := n.peer(peerID)
	if !ok {
		return time.Time{}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return p.lastContact
}

// probeRound is what one tick of both probe loops does: each node probes the
// other once through the real probeOnce path.
func probeRound(t *testing.T, a, b *reachNode) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pb, _ := a.peer(b.cfg.NodeID)
	pa, _ := b.peer(a.cfg.NodeID)
	a.probeOnce(ctx, pb)
	b.probeOnce(ctx, pa)
}

// B lists a busy endpoint first (HTTP 503 with Retry-After on probe and sync)
// and a healthy one second. A must still reach DUPLEX with B and deliver a
// message, because a working advertised endpoint exists.
func TestReachDuplexWhenFirstEndpointIsBusyAndSecondWorks(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	busy := newFakeEndpoint(t, b, http.StatusServiceUnavailable, "5")
	rs.publish([]roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, busy.URL, "https://"+b.listen),
	}, a, b)

	probeRound(t, a, b)

	mode, ev := observedMode(t, a, "b")
	if mode != pairmode.Duplex {
		t.Errorf("A should be in DUPLEX with B after one probe round, but it reports %s; evidence %+v; "+
			"the busy first endpoint was hit %d time(s) and the working second endpoint was never tried",
			mode, ev, busy.hits.Load())
	}

	// Carry one message end to end through A's real send path and sync.
	req := httptest.NewRequest(http.MethodPost, "/v1/send",
		strings.NewReader(`{"to":"b","text":"hello past the busy endpoint"}`))
	out, err := a.apiSend(req)
	if err != nil {
		t.Fatalf("A could not queue the message: %v", err)
	}
	msgID := out.(*localapi.SendResponse).MsgID
	pb, _ := a.peer("b")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := a.syncOnce(ctx, pb); err != nil {
		t.Fatalf("A could not sync the message to B: %v", err)
	}
	got := b.st.ListIn(func(r *store.InRecord) bool { return r.From == "a" })
	if len(got) != 1 || string(got[0].Plaintext) != "hello past the busy endpoint" {
		t.Fatalf("B should hold exactly one message from A with the sent text, got %d record(s)", len(got))
	}
	if o, ok := a.st.GetOut(msgID); !ok || o.State != envelope.Accepted {
		t.Fatalf("A's outbox record should be ACCEPTED by B, got %+v", o)
	}
	// The busy endpoint asked for 5 s (Retry-After) and must not have been
	// tried again by the probe round and the sync that followed within it.
	if hits := busy.hits.Load(); hits != 1 {
		t.Errorf("the busy endpoint should have been tried once and then left alone for its Retry-After, got %d hits", hits)
	}
}

// B starts with a dead endpoint (nothing listens) and an endpoint that refuses
// with HTTP 401. Neither works, so A cannot dial B, and since B can still dial
// A the pair is THEY_DIAL. Then a working endpoint is added to B's roster entry
// while both old ones keep failing. With neither node restarted, the pair must
// be back in DUPLEX within recoveryBoundRounds probe rounds.
func TestReachRecoversToDuplexWhenWorkingEndpointIsAdded(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	dead := nothingListening(t)
	refuse := newFakeEndpoint(t, b, http.StatusUnauthorized, "")
	rs.publish([]roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, dead, refuse.URL),
	}, a, b)

	for i := 0; i < 3; i++ {
		probeRound(t, a, b)
	}
	mode, ev := observedMode(t, a, "b")
	if mode != pairmode.TheyDial {
		t.Fatalf("before the new endpoint A should be THEY_DIAL (its dials fail, B dials A), got %s; evidence %+v", mode, ev)
	}
	if ev.LastDialOKAgeS >= 0 || ev.LastDialFailAgeS < 0 || ev.LastRefusedAgeS < 0 {
		t.Fatalf("A should hold no success, one cannot-reach record (the dead endpoint) and one "+
			"service-refused record (the 401 endpoint), kept apart: %+v", ev)
	}

	// The operator adds a working endpoint; the dead and refusing ones stay.
	rs.publish([]roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, dead, refuse.URL, "https://"+b.listen),
	}, a, b)
	published := time.Now()

	for round := 1; round <= recoveryBoundRounds; round++ {
		probeRound(t, a, b)
		if m, ev := observedMode(t, a, "b"); m == pairmode.Duplex {
			t.Logf("recovered to DUPLEX after %d probe round(s) (bound: %d rounds = %d s)", round, recoveryBoundRounds, recoveryBoundSec)
			// The stepped rounds must not hide a scheduling problem: a real
			// probeOnce from A really reached B's own listener through the
			// new endpoint (only B's real listener records contact from A).
			if ev.LastDialOKAgeS < 0 {
				t.Errorf("A reports DUPLEX but has no successful dial recorded: %+v", ev)
			}
			if !contactAt(b, "a").After(published) {
				t.Errorf("B saw no authenticated request from A after the new endpoint was published, " +
					"so A's probe did not reach B's real listener")
			}
			return
		}
	}
	mode, ev = observedMode(t, a, "b")
	t.Fatalf("A did not return to DUPLEX within %d probe rounds (%d s of the 60 s schedule); it reports %s; evidence %+v; "+
		"the refusing endpoint was hit %d time(s) and the working endpoint was never tried",
		recoveryBoundRounds, recoveryBoundSec, mode, ev, refuse.hits.Load())
}
