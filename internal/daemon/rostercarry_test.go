package daemon

// Tests for review finding 5: over a one-way link, roster catch-up must not
// depend on dialling back. The side that learns of a higher roster sequence
// used to fetch it by dialling the other side (net.go maybeFetchRoster); when
// that side has no listener, or the dialled direction does not work, the
// update stalled. The bidirectional sync exchange must instead carry bounded,
// coordinator-signed segments of the roster chain, which the receiver
// verifies exactly as it verifies any carried roster (pinned coordinator key,
// prev-hash links).
//
// Nodes are real in-process daemons (see reach_test.go). Sync rounds are
// stepped by hand: one round is one A.syncOnce, the exchange the sync loop
// makes on each of its due ticks. Nothing here waits for a 30 s or 60 s timer.
//
// The tests drive behaviour only, never a wire format: they read the roster
// stores of both nodes and meter the HTTP exchanges through a proxy. The one
// assumption about the implementation is that a sender builds the segment from
// its roster history on disk (Store.Get), which test 3 corrupts.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/roster"
)

// Carriage limits the tests assert. One sync exchange may move at most
// carriageMaxVersions roster versions, and no exchange body, request or
// response, may exceed carriageMaxBytes. A roster for a handful of hosts is
// about 1 KiB, so 8 versions fit in a fraction of 32 KiB, while a hostile or
// confused peer cannot make an exchange carry an unbounded chain.
const (
	carriageMaxVersions = 8
	carriageMaxBytes    = 32 << 10
)

// catchUpRounds is how many sync rounds a node needs to learn `missing`
// roster versions over a link where it cannot dial the sender.
//
// Why this number: the initiator makes one exchange per round (SPEC 4: an
// I_DIAL initiator syncs at once when it has something to send and every 30 s
// otherwise, so a round is at most 30 s). In the first round it learns where
// the peer stands, because every sync response already carries the responder's
// roster seq (SPEC 3). From the second round on each exchange carries up to
// carriageMaxVersions versions. So the bound is 1 + ceil(missing / cap):
// 2 rounds (at most 60 s, one probe interval) for the 2 versions of test 1,
// and 5 rounds (at most 150 s, the contact freshness window) for the 30
// versions of test 2. An implementation that carries in the first round
// already is faster and still passes.
func catchUpRounds(missing int) int {
	return 1 + (missing+carriageMaxVersions-1)/carriageMaxVersions
}

// returnsWithin reports whether f returns inside d.
func returnsWithin(d time.Duration, f func()) bool {
	done := make(chan struct{})
	go func() {
		f()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// publishHistory signs roster versions 1..total naming a and b and installs
// them one by one: a gets all of them, b only the first bHas. Every version
// differs (a's Role carries the version number), so each has its own hash.
func publishHistory(t *testing.T, rs *rosterSigner, a, b *reachNode, aListen, bListen []string, total, bHas int) {
	t.Helper()
	for v := 1; v <= total; v++ {
		na := withListen(a.pub, aListen...)
		na.Role = fmt.Sprintf("v%d", v)
		nb := withListen(b.pub, bListen...)
		on := []*reachNode{a}
		if v <= bHas {
			on = append(on, b)
		}
		rs.publish([]roster.Node{na, nb}, on...)
	}
}

// assertRosterChain checks that node n is at roster seq want, holds every
// version 1..want in history, each signed by the coordinator, each linked by
// hash to the one before, and that current is the newest.
func assertRosterChain(t *testing.T, rs *rosterSigner, n *reachNode, want uint64) {
	t.Helper()
	name := n.cfg.NodeID
	cur, raw := n.rs.Current()
	if cur == nil || cur.Seq != want {
		got := uint64(0)
		if cur != nil {
			got = cur.Seq
		}
		t.Errorf("%s is at roster seq %d, want %d", name, got, want)
		return
	}
	pub := rs.sk.Public().(ed25519.PublicKey)
	for seq := want; seq >= 1; seq-- {
		b, err := n.rs.Get(seq)
		if err != nil {
			t.Errorf("%s: roster seq %d is missing from history: %v", name, seq, err)
			return
		}
		r, err := roster.Verify(b, roster.Keyring{Captain: pub})
		if err != nil || r.Seq != seq {
			t.Errorf("%s: history seq %d does not verify against the coordinator key (%v)", name, seq, err)
			return
		}
		if seq > 1 {
			pb, err := n.rs.Get(seq - 1)
			if err != nil {
				t.Errorf("%s: roster seq %d is missing from history: %v", name, seq-1, err)
				return
			}
			if ph, _ := roster.Hash(pb); r.Prev != ph {
				t.Errorf("%s: roster seq %d does not link to the hash of seq %d", name, seq, seq-1)
			}
		}
		if seq == want && !bytes.Equal(b, raw) {
			t.Errorf("%s: current is not the newest history file", name)
		}
	}
}

// syncRounds runs up to max sync rounds from a to b (one a.syncOnce each) and
// stops early once b is at want. After each round it waits up to settle for b
// to reach want (only the dial-based path is asynchronous). It returns the
// rounds used and b's seq after every round.
func syncRounds(t *testing.T, a *reachNode, pb *peer, b *reachNode, max int, want uint64, settle time.Duration) (int, []uint64) {
	t.Helper()
	ctx, cancel := syncCtx()
	defer cancel()
	var seqs []uint64
	for round := 1; round <= max; round++ {
		if err := a.syncOnce(ctx, pb); err != nil {
			t.Fatalf("round %d: the sync from %s to %s failed: %v", round, a.cfg.NodeID, b.cfg.NodeID, err)
		}
		deadline := time.Now().Add(settle)
		for b.rs.Seq() < want && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		seqs = append(seqs, b.rs.Seq())
		if b.rs.Seq() >= want {
			return round, seqs
		}
	}
	return max, seqs
}

// meteredEndpoint is an HTTPS endpoint that forwards every request to a real
// node's listener and records how large each exchange was. It presents the
// node's own TLS certificate so the roster's pin accepts it, and passes the
// authentication headers and bodies through untouched, so the signatures on
// both sides stay valid.
type meteredEndpoint struct {
	URL  string
	mu   sync.Mutex
	seen []exchangeSize
}

type exchangeSize struct {
	path      string
	req, resp int
}

func newMeteredEndpoint(t *testing.T, target *reachNode) *meteredEndpoint {
	t.Helper()
	m := &meteredEndpoint{}
	client := &http.Client{Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	headers := []string{auth.HeaderName, "Content-Type"}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req, err := http.NewRequest(r.Method, "https://"+target.listen+r.URL.Path, bytes.NewReader(body))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		for _, h := range headers {
			if v := r.Header.Get(h); v != "" {
				req.Header.Set(h, v)
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		rb, _ := io.ReadAll(resp.Body)
		for _, h := range headers {
			if v := resp.Header.Get(h); v != "" {
				w.Header().Set(h, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		w.Write(rb)
		m.mu.Lock()
		m.seen = append(m.seen, exchangeSize{path: r.URL.Path, req: len(body), resp: len(rb)})
		m.mu.Unlock()
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{target.keys.TLS}, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	m.URL = srv.URL
	return m
}

func (m *meteredEndpoint) exchanges() []exchangeSize {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]exchangeSize(nil), m.seen...)
}

// oneWayPair is A, which has no listener at all and is ahead on the roster,
// and B, which listens and is behind.
type oneWayPair struct {
	rs     *rosterSigner
	a, b   *reachNode
	pb     *peer // A's view of B
	bEntry []string
}

// newOneWayPair builds the pair. A's roster entry has no listen address and A
// has no listener, so nothing can dial A; B's entry is bListen (the real
// address, or a metering endpoint in front of it).
func newOneWayPair(t *testing.T, total, bHas int, bListen func(b *reachNode) []string) *oneWayPair {
	t.Helper()
	rs := newRosterSigner(t)
	a := newReachNodeWith(t, "a", rs.pub, false)
	b := newReachNode(t, "b", rs.pub)
	entry := []string{"https://" + b.listen}
	if bListen != nil {
		entry = bListen(b)
	}
	publishHistory(t, rs, a, b, nil, entry, total, bHas)
	pb, _ := a.peer("b")
	if rn, ok := b.rosterNode("a"); !ok || len(rn.Listen) != 0 {
		t.Fatalf("setup: B must have no address to dial A at, got %v", rn)
	}
	if a.rs.Seq() != uint64(total) || b.rs.Seq() != uint64(bHas) {
		t.Fatalf("setup: A is at %d and B at %d, want %d and %d", a.rs.Seq(), b.rs.Seq(), total, bHas)
	}
	return &oneWayPair{rs: rs, a: a, b: b, pb: pb, bEntry: entry}
}

// A has no listener, is on roster seq 12, and B (which listens) is on seq 10.
// B cannot dial A, so the only way to the two missing versions is the sync A
// itself starts. B must reach seq 12 within catchUpRounds(2) rounds with a
// verified chain.
//
// Expected to fail on the current code: B's handleSync calls maybeFetchRoster
// (sync.go:222), which returns at net.go:333-334 because A's roster entry has
// no listen address ("carries rosters via sync only (not in slice 1)"), and
// nothing else in the exchange carries a roster, so B stays on seq 10.
func TestRosterCatchUpCarriedInSyncWhenPeerCannotBeDialed(t *testing.T) {
	pr := newOneWayPair(t, 12, 10, nil)
	bound := catchUpRounds(2)
	rounds, seqs := syncRounds(t, pr.a, pr.pb, pr.b, bound, 12, 0)
	if pr.b.rs.Seq() != 12 {
		t.Errorf("after %d sync rounds (the bound for 2 missing versions) B is at roster seq %d, want 12; "+
			"B's seq after each round: %v", bound, pr.b.rs.Seq(), seqs)
	}
	t.Logf("B reached seq %d in %d round(s); bound %d", pr.b.rs.Seq(), rounds, bound)
	assertRosterChain(t, pr.rs, pr.b, 12)
	assertRosterChain(t, pr.rs, pr.a, 12)
}

// A is on seq 40 and B on seq 10, so 30 versions are missing. Each exchange
// may carry at most carriageMaxVersions versions and carriageMaxBytes bytes.
// After the rounds that cap implies, B must be on seq 40 with a verified chain,
// and no exchange may have carried more than the cap.
//
// Expected to fail on the current code for the same reason as test 1
// (net.go:333-334): B never moves. The cap checks pass vacuously there and
// start to matter once carriage exists, which is what they are for.
func TestRosterCatchUpCarriageIsBounded(t *testing.T) {
	var meter *meteredEndpoint
	pr := newOneWayPair(t, 40, 10, func(b *reachNode) []string {
		meter = newMeteredEndpoint(t, b)
		return []string{meter.URL}
	})
	bound := catchUpRounds(30)
	prev := pr.b.rs.Seq()
	ctx, cancel := syncCtx()
	defer cancel()
	rounds := 0
	for rounds < bound && pr.b.rs.Seq() < 40 {
		rounds++
		if err := pr.a.syncOnce(ctx, pr.pb); err != nil {
			t.Fatalf("round %d: the sync failed: %v", rounds, err)
		}
		now := pr.b.rs.Seq()
		if now-prev > carriageMaxVersions {
			t.Errorf("round %d moved B from seq %d to %d: %d versions in one exchange, the cap is %d",
				rounds, prev, now, now-prev, carriageMaxVersions)
		}
		prev = now
	}
	if pr.b.rs.Seq() != 40 {
		t.Errorf("after %d rounds (the bound for 30 missing versions at %d per exchange) B is at seq %d, want 40",
			bound, carriageMaxVersions, pr.b.rs.Seq())
	}
	syncs := 0
	for _, x := range meter.exchanges() {
		if x.path != "/v1/sync" {
			continue
		}
		syncs++
		if x.req > carriageMaxBytes || x.resp > carriageMaxBytes {
			t.Errorf("a sync exchange carried %d bytes out and %d back; the cap is %d each way", x.req, x.resp, carriageMaxBytes)
		}
	}
	if syncs == 0 {
		t.Errorf("the metering endpoint saw no sync exchange, so the byte cap was not checked")
	}
	assertRosterChain(t, pr.rs, pr.b, 40)
}

// A carried segment is data, not authority. If A's copy of roster seq 11 has a
// bad signature, or has a good signature but does not link to what B holds
// and to seq 12, B must refuse it: it stays on seq 10, writes no history, and
// keeps authenticating requests. Once A's copy is sound again, B catches up
// within the bound, so a refusal leaves nothing wedged.
//
// The test corrupts A's roster history file for seq 11 on disk, which is where
// a segment is built from (see the file comment).
//
// Expected to fail on the current code at the last step only: the refusals
// pass vacuously because nothing is carried, but after A's file is repaired B
// still stays on seq 10 (net.go:333-334), so "catches up within the bound"
// fails. The refusal checks are what keep a fix honest.
func TestRosterCarriageIsNotAuthority(t *testing.T) {
	cases := []struct {
		name   string
		tamper func(t *testing.T, pr *oneWayPair, orig []byte) []byte
	}{
		{"signature does not verify", func(t *testing.T, pr *oneWayPair, orig []byte) []byte {
			var doc map[string]any
			if err := json.Unmarshal(orig, &doc); err != nil {
				t.Fatal(err)
			}
			sig, _ := doc["sig"].(string)
			flipped := "B"
			if strings.HasPrefix(sig, "B") {
				flipped = "C"
			}
			doc["sig"] = flipped + sig[1:]
			out, _ := json.Marshal(doc)
			return out
		}},
		{"signed correctly but does not link to seq 12", func(t *testing.T, pr *oneWayPair, orig []byte) []byte {
			// A genuine, coordinator-signed seq 11 that follows seq 10 but is
			// not the seq 11 that seq 12 names as its parent.
			v10, err := pr.a.rs.Get(10)
			if err != nil {
				t.Fatal(err)
			}
			r, err := roster.Parse(orig)
			if err != nil {
				t.Fatal(err)
			}
			r.Nodes[0].Role = "not-the-real-version-11"
			out, err := roster.SignV1(r, pr.rs.sk, v10, nil)
			if err != nil {
				t.Fatal(err)
			}
			return out
		}},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			pr := newOneWayPair(t, 12, 10, nil)
			path := filepath.Join(pr.a.dataDir, "roster", "history", "000011.json")
			orig, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, c.tamper(t, pr, orig), 0o644); err != nil {
				t.Fatal(err)
			}

			bound := catchUpRounds(2)
			syncRounds(t, pr.a, pr.pb, pr.b, bound, 12, 0)
			if got := pr.b.rs.Seq(); got != 10 {
				t.Errorf("B accepted a bad segment and is at seq %d, want it to stay at 10", got)
			}
			for _, seq := range []uint64{11, 12} {
				if _, err := os.Stat(filepath.Join(pr.b.dataDir, "roster", "history", fmt.Sprintf("%06d.json", seq))); err == nil {
					t.Errorf("B wrote roster seq %d to history from a bad segment", seq)
				}
			}
			entries, _ := os.ReadDir(filepath.Join(pr.b.dataDir, "roster", "history"))
			if len(entries) != 10 {
				t.Errorf("B's history has %d files, want the original 10", len(entries))
			}

			// B still authenticates: its roster reads answer at once, and a
			// real signed request from A is accepted.
			if !returnsWithin(time.Second, func() { pr.b.rs.Current(); pr.b.rs.Seq() }) {
				t.Fatal("B's roster reads hang after refusing a bad segment; authentication would hang with them")
			}
			before := time.Now()
			ctx, cancel := syncCtx()
			defer cancel()
			pr.a.probeOnce(ctx, pr.pb)
			if !contactAt(pr.b, "a").After(before) {
				t.Errorf("B did not accept an authenticated request from A after refusing the bad segment")
			}

			// A's copy is repaired; the next rounds must now succeed.
			if err := os.WriteFile(path, orig, 0o644); err != nil {
				t.Fatal(err)
			}
			rounds, seqs := syncRounds(t, pr.a, pr.pb, pr.b, bound, 12, 0)
			if pr.b.rs.Seq() != 12 {
				t.Errorf("after A's copy was repaired B is at seq %d after %d rounds (bound %d), want 12; B's seq per round: %v",
					pr.b.rs.Seq(), rounds, bound, seqs)
			}
			assertRosterChain(t, pr.rs, pr.b, 12)
		})
	}
}

// The dial-based path must keep working: with both sides listening, B (behind)
// learns A's seq from the exchange and may fetch the missing versions by
// dialling A, or take them from the carried segment. Either way B must
// converge within the same bound. This is the guard that the fix does not
// replace one path with the other.
//
// Expected to PASS on the current code (sync.go:222 and net.go:336-346, the
// dial-based fetch) and must keep passing.
func TestRosterCatchUpStillWorksWhenBothSidesListen(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	publishHistory(t, rs, a, b, []string{"https://" + a.listen}, []string{"https://" + b.listen}, 12, 10)
	pb, _ := a.peer("b")
	if rn, ok := b.rosterNode("a"); !ok || len(rn.Listen) == 0 {
		t.Fatalf("setup: B must have an address to dial A at, got %v", rn)
	}
	bound := catchUpRounds(2)
	// The dial-based fetch runs in the background, so allow it a moment to land.
	rounds, seqs := syncRounds(t, a, pb, b, bound, 12, 3*time.Second)
	if b.rs.Seq() != 12 {
		t.Errorf("with both sides listening B is at seq %d after %d rounds (bound %d), want 12; per round: %v",
			b.rs.Seq(), rounds, bound, seqs)
	}
	assertRosterChain(t, rs, b, 12)
}
