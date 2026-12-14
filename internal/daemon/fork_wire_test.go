package daemon

// Batch seventeen, item 3: the hard stop must not be reachable without
// authority, proven over the wire.
//
// Batch fourteen proved the ordering fix at the unit level: a candidate at the
// current sequence that does not authenticate, or carries one signature where
// the roster is v2, or names an impossible sequence, must be refused as itself
// and must not be recorded as a fork. A fork stops every future install, so an
// in-roster peer that can raise one with a file it never signed can freeze the
// node for free.
//
// This test drives the real path: two in-process daemons A and B with real TLS
// listeners and a shared v2 roster. A posts the real signed /v1/sync request
// that a peer sends, carrying each bad candidate in RosterSegment. The receiver
// must stay on its roster, record no roster/fork.json, and still accept the
// next legitimate roster over the same wire.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// wireNode is one in-process daemon with a real peer listener.
type wireNode struct {
	*Node
	dir    string
	listen string
	keys   *identity.Keys
	log    *syncBuffer
}

// syncBuffer is a bytes.Buffer two goroutines may touch: the nodes' handlers
// write log lines while the test reads them, and the review gate runs with
// -race. It records rather than serialises anything of its own.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (n int, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func freeListen(t *testing.T) string { return freeAddr(t) }

// newWirePair builds two nodes that share a v2 roster signed by the routine
// pair, installs it on both, and starts their listeners. A is in B's roster and
// vice versa, so a request A signs authenticates at B.
func newWirePair(t *testing.T) (*wireNode, *wireNode, *rotKeys, []byte) {
	t.Helper()
	k := newRotKeys(t)
	type staged struct {
		id, dir, listen string
		keys            *identity.Keys
		entry           roster.Node
	}
	// freeAddr listens on :0, notes the port and closes, so the port is free again
	// the instant it is returned. Two calls in a row can therefore be handed the
	// SAME port - whichever node binds first wins and the second fails with
	// 'address already in use'. That is a test fixture bug, not a product one, and
	// it is what made CI fail intermittently with a different test named each run.
	var nodes []*staged
	var used []string
	for _, id := range []string{"a", "b"} {
		var listen string
		for attempt := 0; attempt < 50; attempt++ {
			listen = freeListen(t)
			taken := false
			for _, u := range used {
				if u == listen {
					taken = true
					break
				}
			}
			if !taken {
				break
			}
		}
		used = append(used, listen)
		s := &staged{id: id, dir: t.TempDir(), listen: listen}
		cfg := &config.Config{
			NodeID: id, Listen: s.listen, Advertise: "https://" + s.listen,
			APIAddr:        "127.0.0.1:0",
			CoordinatorKey: k.capPub, MateKey: k.matePub, RecoveryKey: k.recPub,
		}
		if err := config.Init(s.dir, cfg); err != nil {
			t.Fatal(err)
		}
		keys, err := identity.Init(s.dir, id)
		if err != nil {
			t.Fatal(err)
		}
		s.keys = keys
		pub := keys.Public()
		s.entry = roster.Node{ID: pub.ID, SignKey: pub.SignKey, EncKey: pub.EncKey, TLSSPKI: pub.TLSSPKI,
			Listen: []string{"https://" + s.listen}}
		if id == "a" {
			// Node a is the Keeper: the roster designates it by role, which is
			// the only carrier the signed document has (batch twenty, item 4).
			// Nothing reads this field except the delegation ledger.
			s.entry.Role = "keeper"
		}
		nodes = append(nodes, s)
	}
	raw, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{nodes[0].entry, nodes[1].entry}},
		[]roster.Signer{{KeyID: roster.KeyCaptain, Key: k.cap}, {KeyID: roster.KeyMate, Key: k.mate}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var out []*wireNode
	for _, s := range nodes {
		w := &wireNode{dir: s.dir, listen: s.listen, keys: s.keys, log: &syncBuffer{}}
		cfg, err := config.Load(s.dir)
		if err != nil {
			t.Fatal(err)
		}
		kr, err := cfg.Keyring()
		if err != nil {
			t.Fatal(err)
		}
		rs, err := roster.OpenStore(s.dir, kr)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := rs.Install(raw, nil); err != nil || !ok {
			t.Fatalf("%s: install roster: ok=%v err=%v", s.id, ok, err)
		}
		st, err := store.Open(s.dir)
		if err != nil {
			t.Fatal(err)
		}
		n := &Node{
			dataDir: s.dir, version: "test", cfg: cfg, keys: s.keys, rs: rs, st: st,
			log:      slog.New(slog.NewTextHandler(w.log, &slog.HandlerOptions{Level: slog.LevelDebug})),
			verifier: auth.NewVerifier(s.id),
			start:    time.Now(), firstAt: time.Now().Add(time.Hour), incarnation: s.id,
			outSem: make(chan struct{}, exchange.MaxOutboundSessions),
			inSem:  make(chan struct{}, exchange.MaxInboundSessions),
			fatal:  make(chan error, 4), peers: map[string]*peer{},
			conns: newConnTracker(), blobs: newBlobState(), xlog: newExchangeLog(),
			probes: &probeWatch{first: map[string]bool{}},
		}
		n.conns.log = n.log
		ctx, cancel := context.WithCancel(context.Background())
		n.ctx = ctx
		srv, err := n.startListener()
		if err != nil {
			t.Fatal(err)
		}
		n.ensurePeers()
		t.Cleanup(func() { cancel(); srv.Close(); n.wg.Wait() })
		w.Node = n
		out = append(out, w)
	}
	return out[0], out[1], k, raw
}

// craftAtSeq signs a roster with an arbitrary sequence that roster.Sign would
// never produce, so the test can present "a sequence that cannot exist". The
// signature is real: it covers the canonical document the verifier will hash.
func craftAtSeq(t *testing.T, r *roster.Roster, signers []roster.Signer) []byte {
	t.Helper()
	r.RosterV = roster.RosterV2
	r.Schema = 1
	r.Sig = ""
	r.Sigs = nil
	raw0, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	x, err := jcs.Decode(raw0)
	if err != nil {
		t.Fatal(err)
	}
	m := x.(map[string]any)
	delete(m, "sig")
	delete(m, "sigs")
	c, err := jcs.Encode(m)
	if err != nil {
		t.Fatal(err)
	}
	var sigs []roster.Sig
	for _, s := range signers {
		sigs = append(sigs, roster.Sig{KeyID: s.KeyID, Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(s.Key, c))})
	}
	sort.Slice(sigs, func(i, j int) bool { return sigs[i].KeyID < sigs[j].KeyID })
	r.Sigs = sigs
	out, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// postSegment sends the signed /v1/sync request a peer sends, carrying one
// segment. It returns the HTTP status.
func postSegment(t *testing.T, from *wireNode, to *wireNode, versions [][]byte, fromSeq uint64, toSeq uint64) int {
	t.Helper()
	seg := &exchange.RosterSegment{FromSeq: fromSeq}
	for _, v := range versions {
		seg.Versions = append(seg.Versions, json.RawMessage(v))
	}
	req := exchange.Request{From: from.cfg.NodeID, To: to.cfg.NodeID, RosterSeq: toSeq,
		Envelopes: []envelope.Wrapper{}, Acks: []store.Answer{}, RosterSegment: seg}
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	hdr, _ := auth.SignRequest(from.keys, http.MethodPost, "/v1/sync", body, to.cfg.NodeID)
	hr, err := http.NewRequest(http.MethodPost, "https://"+to.listen+"/v1/sync", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	hr.Header.Set(auth.HeaderName, hdr)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := client.Do(hr.WithContext(context.Background()))
	if err != nil {
		t.Fatalf("post /v1/sync: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

func noForkOnDisk(t *testing.T, n *wireNode) {
	t.Helper()
	if n.rs.Fork() != nil {
		t.Fatalf("a fork was recorded: %+v", n.rs.Fork())
	}
	if _, err := os.Stat(filepath.Join(n.dir, "roster", "fork.json")); err == nil {
		t.Fatal("roster/fork.json exists although no fork was raised")
	}
}

func TestInRosterPeerCannotRaiseAForkOverTheWire(t *testing.T) {
	a, b, k, held := newWirePair(t)
	var cur roster.Roster
	if err := json.Unmarshal(held, &cur); err != nil {
		t.Fatal(err)
	}
	prevHash, err := roster.Hash(held)
	if err != nil {
		t.Fatal(err)
	}
	if b.rs.Seq() != 1 {
		t.Fatalf("receiver starts at seq %d, want 1", b.rs.Seq())
	}

	// 1. A candidate at the current sequence signed by nothing. Its content is
	// changed so it is not a byte-identical copy of what the node holds.
	noSig := cur
	noSig.Sigs = nil
	noSig.Sig = ""
	noSig.Nodes = append([]roster.Node(nil), cur.Nodes...)
	noSig.Nodes[0].Listen = []string{"https://127.0.0.1:9"}
	noSigRaw, err := json.MarshalIndent(&noSig, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	// 2. A candidate at the current sequence that carries one signature where
	// the roster is v2: a v1 document signed by the pinned captain. It
	// authenticates (one pinned captain signature is a valid v1 roster) and is
	// exactly the candidate that becomes fork evidence if legality is checked
	// after the hash instead of before it.
	oneSig := append([]roster.Node(nil), cur.Nodes...)
	oneSig[0].Listen = []string{"https://127.0.0.1:10"}
	v1doc := roster.Roster{Schema: 1, Nodes: oneSig}
	oneKeyRaw, err := roster.SignV1(&v1doc, k.cap, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// 3. A candidate with an impossible sequence: a real, fully signed version
	// that skips from 1 to 5.
	jump := roster.Roster{Schema: 1, Seq: 5, Prev: prevHash, IssuedAt: "2026-12-01T00:00:00Z",
		Epoch: cur.Epoch, Nodes: cur.Nodes}
	jumpRaw := craftAtSeq(t, &jump, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: k.cap}, {KeyID: roster.KeyMate, Key: k.mate}})

	cases := []struct {
		name string
		raw  []byte
	}{
		{"signed-by-nothing", noSigRaw},
		{"one-key-v2", oneKeyRaw},
		{"impossible-sequence", jumpRaw},
	}
	for _, c := range cases {
		status := postSegment(t, a, b, [][]byte{c.raw}, 1, 1)
		if status != http.StatusOK {
			t.Fatalf("%s: the exchange itself failed with HTTP %d; a bad segment must be dropped, not fail the sync", c.name, status)
		}
		if got := b.rs.Seq(); got != 1 {
			t.Fatalf("%s: the receiver moved to seq %d", c.name, got)
		}
		noForkOnDisk(t, b)
	}
	if n := strings.Count(b.log.String(), "carried roster segment refused"); n != 3 {
		t.Fatalf("receiver refused %d carried segments, want 3:\n%s", n, b.log.String())
	}

	// The next legitimate roster (a real successor signed by the routine pair)
	// still installs over the same wire.
	next, err := roster.Sign(&roster.Roster{Nodes: cur.Nodes},
		[]roster.Signer{{KeyID: roster.KeyCaptain, Key: k.cap}, {KeyID: roster.KeyMate, Key: k.mate}}, held, nil)
	if err != nil {
		t.Fatal(err)
	}
	if status := postSegment(t, a, b, [][]byte{next}, 2, 1); status != http.StatusOK {
		t.Fatalf("the next legitimate roster: HTTP %d", status)
	}
	if got := b.rs.Seq(); got != 2 {
		t.Fatalf("after the legitimate roster the receiver is at seq %d, want 2", got)
	}
	noForkOnDisk(t, b)
}
