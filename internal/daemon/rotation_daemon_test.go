package daemon

// Batch seventeen, item 2: rotation at the daemon level, not only in the store.
//
// The unit tests in internal/roster prove the rule. These tests prove the path
// a node actually takes: the successor-signed roster arrives through the
// daemon's own install path (roster/incoming -> scanIncoming -> installRoster),
// rotation.json is written, a roster signed by the retired key is refused and
// the refusal survives a restart, and a rotation that has run out of its window
// is a refused start naming the key and how long.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

type rotKeys struct {
	cap, mate, rec, capNext             ed25519.PrivateKey
	capPub, matePub, recPub, capNextPub string
}

func genRotKey(t *testing.T, dir, name string) (ed25519.PrivateKey, string) {
	t.Helper()
	path := filepath.Join(dir, name+".key")
	pub, err := identity.GenerateCoordinatorKey(path)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := identity.LoadEd25519(path)
	if err != nil {
		t.Fatal(err)
	}
	return sk, pub
}

func newRotKeys(t *testing.T) *rotKeys {
	t.Helper()
	dir := t.TempDir()
	k := &rotKeys{}
	k.cap, k.capPub = genRotKey(t, dir, "captain")
	k.mate, k.matePub = genRotKey(t, dir, "mate")
	k.rec, k.recPub = genRotKey(t, dir, "recovery")
	k.capNext, k.capNextPub = genRotKey(t, dir, "captain-next")
	return k
}

// rotNode is one in-process daemon node whose roster state is exercised through
// the daemon's own install path. It has no peer listener: this test is about a
// roster arriving, not about who sent it.
type rotNode struct {
	*Node
	dir  string
	cfg  *config.Config
	keys *identity.Keys
	raw  []byte
	log  *bytes.Buffer
}

// newRotNode initialises one node pinned to the three current keys and the
// declared successor of the captain, installs a first roster signed by the
// routine pair, and returns the daemon node. start is the key_rotation_start.
func newRotNode(t *testing.T, k *rotKeys, start time.Time) *rotNode {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{
		NodeID: "n1", APIAddr: "127.0.0.1:0",
		CoordinatorKey: k.capPub, MateKey: k.matePub, RecoveryKey: k.recPub,
		CoordinatorKeyNext: k.capNextPub,
	}
	if !start.IsZero() {
		cfg.KeyRotationStart = start.UTC().Format(time.RFC3339)
	}
	if err := config.Init(dir, cfg); err != nil {
		t.Fatal(err)
	}
	keys, err := identity.Init(dir, "n1")
	if err != nil {
		t.Fatal(err)
	}
	pub := keys.Public()
	entry := roster.Node{ID: pub.ID, SignKey: pub.SignKey, EncKey: pub.EncKey, TLSSPKI: pub.TLSSPKI, Listen: []string{}}
	raw, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{entry}},
		[]roster.Signer{{KeyID: roster.KeyCaptain, Key: k.cap}, {KeyID: roster.KeyMate, Key: k.mate}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := cfg.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := rs.Install(raw, nil); err != nil || !ok {
		t.Fatalf("install base roster: ok=%v err=%v", ok, err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	buf := &bytes.Buffer{}
	n := &Node{
		dataDir: dir, version: "test", cfg: cfg, keys: keys, rs: rs, st: st,
		log:         slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})),
		start:       time.Now(),
		incarnation: "rot-test",
		fatal:       make(chan error, 4), peers: map[string]*peer{},
	}
	return &rotNode{Node: n, dir: dir, cfg: cfg, keys: keys, raw: raw, log: buf}
}

// next signs the successor version. signers are the key ids and private keys
// that sign it; prev is the version it supersedes.
func (r *rotNode) next(t *testing.T, signers []roster.Signer, prev []byte) []byte {
	t.Helper()
	var cur roster.Roster
	if err := json.Unmarshal(prev, &cur); err != nil {
		t.Fatal(err)
	}
	nr := &roster.Roster{Nodes: cur.Nodes, Limits: cur.Limits}
	nr.Epoch = roster.NextEpoch(&cur, signers)
	nr.Recovery = roster.HasRecovery(signers)
	raw, err := roster.Sign(nr, signers, prev, nil)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// deliver drops a roster file into roster/incoming and runs the daemon's scan,
// which is what the housekeeping loop does every five seconds.
func (r *rotNode) deliver(t *testing.T, raw []byte) {
	t.Helper()
	p := filepath.Join(r.rs.IncomingDir(), "offered.json")
	if err := os.WriteFile(p, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	r.scanIncoming()
}

func TestDaemonRotationInstallsAndRefusesTheRetiredKey(t *testing.T) {
	k := newRotKeys(t)
	r := newRotNode(t, k, time.Now())

	// (a) The successor-signed roster arrives through the normal install path
	// and becomes current.
	succ := r.next(t, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: k.capNext},
		{KeyID: roster.KeyMate, Key: k.mate},
	}, r.raw)
	r.deliver(t, succ)
	cur, _ := r.rs.Current()
	if cur == nil || cur.Seq != 2 {
		t.Fatalf("after the successor roster the node is at seq %v, want 2", seqOf(cur))
	}
	if strings.Join(cur.Signers, ",") != "captain,mate" {
		t.Fatalf("signers = %v, want [captain mate]", cur.Signers)
	}

	// (b) roster/rotation.json records the rotation.
	var rot struct {
		Rotations []struct {
			KeyID     string `json:"key_id"`
			Retired   string `json:"retired"`
			Successor string `json:"successor"`
			Seq       uint64 `json:"seq"`
		} `json:"rotations"`
	}
	rb, err := os.ReadFile(filepath.Join(r.dir, "roster", "rotation.json"))
	if err != nil {
		t.Fatalf("rotation.json was not written: %v", err)
	}
	if err := json.Unmarshal(rb, &rot); err != nil {
		t.Fatal(err)
	}
	if len(rot.Rotations) != 1 {
		t.Fatalf("rotation records = %d, want 1: %s", len(rot.Rotations), rb)
	}
	rec := rot.Rotations[0]
	if rec.KeyID != roster.KeyCaptain || rec.Seq != 2 {
		t.Fatalf("rotation = %+v, want captain at seq 2", rec)
	}
	if rec.Retired != "ed25519:"+keyHex(k.capPub) {
		t.Fatalf("retired key %q is not the old captain key", rec.Retired)
	}
	if rec.Successor != "ed25519:"+keyHex(k.capNextPub) {
		t.Fatalf("successor key %q is not the new captain key", rec.Successor)
	}

	// (c) A roster signed by the retired key is refused, and the refusal names
	// the retirement. The node stays where it is.
	r.log.Reset()
	oldKey := r.next(t, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: k.cap},
		{KeyID: roster.KeyMate, Key: k.mate},
	}, mustRead(t, filepath.Join(r.dir, "roster", "current.json")))
	r.deliver(t, oldKey)
	if cur, _ := r.rs.Current(); cur == nil || cur.Seq != 2 {
		t.Fatalf("a roster signed by the retired key moved the node to seq %v", seqOf(cur))
	}
	if _, err := os.Stat(filepath.Join(r.dir, "roster", "fork.json")); err == nil {
		t.Fatal("a retired-key roster recorded a fork")
	}
	logged := r.log.String()
	if !strings.Contains(logged, "retired") || !strings.Contains(logged, "captain") {
		t.Fatalf("the refusal does not name the retired key:\n%s", logged)
	}
	if !strings.Contains(logged, "rotation.json") {
		t.Fatalf("the refusal does not name the rotation record:\n%s", logged)
	}
}

func TestDaemonRotationRefusalSurvivesRestart(t *testing.T) {
	k := newRotKeys(t)
	start := time.Now()
	r := newRotNode(t, k, start)
	succ := r.next(t, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: k.capNext},
		{KeyID: roster.KeyMate, Key: k.mate},
	}, r.raw)
	r.deliver(t, succ)
	if cur, _ := r.rs.Current(); cur == nil || cur.Seq != 2 {
		t.Fatalf("rotation did not install before restart")
	}

	// Restart the way the daemon does: open the store again from disk and run.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, r.dir, "test", io.Discard) }()
	// Wait for the daemon's local API, then drop the retired-key roster into
	// the incoming directory and let the housekeeping loop pick it up.
	deadline := time.Now().Add(10 * time.Second)
	for {
		select {
		case err := <-done:
			cancel()
			t.Fatalf("daemon exited at restart: %v", err)
		default:
		}
		if _, err := os.Stat(filepath.Join(r.dir, "run", "api.addr")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("daemon did not start after restart")
		}
		time.Sleep(50 * time.Millisecond)
	}
	cur := mustRead(t, filepath.Join(r.dir, "roster", "current.json"))
	oldKey := r.next(t, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: k.cap},
		{KeyID: roster.KeyMate, Key: k.mate},
	}, cur)
	if err := os.WriteFile(filepath.Join(r.dir, "roster", "incoming", "retired.json"), oldKey, 0o644); err != nil {
		t.Fatal(err)
	}
	// Housekeeping runs every 5 s; wait for the refusal line.
	waitLog(t, filepath.Join(r.dir, "log", "a2a.log"), 12*time.Second, "retired")
	cancel()
	<-done
	after := mustRead(t, filepath.Join(r.dir, "roster", "current.json"))
	if seqOfBytes(t, after) != 2 {
		t.Fatalf("the retired-key roster became current after restart (seq %d)", seqOfBytes(t, after))
	}
	if _, err := os.Stat(filepath.Join(r.dir, "roster", "fork.json")); err == nil {
		t.Fatal("a retired-key roster recorded a fork after restart")
	}
}

func TestDaemonRefusesToStartWhenTheRotationWindowHasRunOut(t *testing.T) {
	k := newRotKeys(t)
	dir := t.TempDir()
	cfg := &config.Config{
		NodeID: "n1", APIAddr: "127.0.0.1:0",
		CoordinatorKey: k.capPub, MateKey: k.matePub, RecoveryKey: k.recPub,
		CoordinatorKeyNext: k.capNextPub,
		KeyRotationStart:   time.Now().Add(-25 * time.Hour).UTC().Format(time.RFC3339),
	}
	if err := config.Init(dir, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := identity.Init(dir, "n1"); err != nil {
		t.Fatal(err)
	}
	err := Run(context.Background(), dir, "test", io.Discard)
	if err == nil {
		t.Fatal("a node with a successor pinned 25 h ago started")
	}
	if !strings.Contains(err.Error(), "captain") {
		t.Fatalf("refusal %q does not name the key", err)
	}
	if !strings.Contains(err.Error(), "25h") {
		t.Fatalf("refusal %q does not say how long the rotation has been pending", err)
	}
}

// --- small helpers ---

func seqOf(r *roster.Roster) any {
	if r == nil {
		return "none"
	}
	return r.Seq
}

func keyHex(pub string) string { return strings.TrimPrefix(pub, "ed25519:") }

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func seqOfBytes(t *testing.T, raw []byte) uint64 {
	t.Helper()
	var v struct {
		Seq uint64 `json:"seq"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v.Seq
}

func waitLog(t *testing.T, path string, d time.Duration, want string) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(path); err == nil && strings.Contains(string(b), want) {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	b, _ := os.ReadFile(path)
	t.Fatalf("log %s never contained %q:\n%s", path, want, b)
}
