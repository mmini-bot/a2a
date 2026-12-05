package roster

// Batch twenty-one, block 1: a roster that becomes current without the rule.
//
// The outside review read roster.go alone and found four ways for a document to
// become current without satisfying the rule it claims to. In order:
//
//   1. a v1 roster could carry an epoch and a recovery flag, because the v1
//      branch of verifySignature read neither, and checkTransition returned
//      before it looked at them: the single-signature exception became a way to
//      raise the epoch a later v2 roster inherits;
//   2. the v2 quorum counted key ids, not key material: two labels pinned to one
//      public key were two signatures;
//   3. a node with no roster took a document at any sequence whose epoch was
//      genesis, so a node could be started anywhere in a chain it had never
//      seen;
//   4. a signature-valid current.json was assigned as the current roster, so a
//      file that had never been installed conferred authority.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

// resignV2 signs a document exactly as it stands: seq, prev and epoch are the
// caller's, not derived from a predecessor. These tests need positions a signer
// would not choose - a root at seq 9, a version its predecessor does not
// support - and Sign always derives them (batch seventeen's impossible
// sequence, reused here).
func resignV2(t *testing.T, k v2keys, r *Roster, keyIDs ...string) []byte {
	t.Helper()
	r.RosterV = RosterV2
	r.Schema = 1
	if r.IssuedAt == "" {
		r.IssuedAt = "2026-12-01T00:00:00Z"
	}
	r.Sig, r.Sigs = "", nil
	for i := range r.Nodes {
		if r.Nodes[i].Listen == nil {
			r.Nodes[i].Listen = []string{}
		}
	}
	sb, err := signingBytes(r)
	if err != nil {
		t.Fatal(err)
	}
	c, err := canonicalForSignature(sb)
	if err != nil {
		t.Fatal(err)
	}
	var sigs []Sig
	for _, id := range keyIDs {
		var sk ed25519.PrivateKey
		switch id {
		case KeyCaptain:
			sk = k.cap
		case KeyMate:
			sk = k.mate
		case KeyRecovery:
			sk = k.off
		}
		sigs = append(sigs, Sig{KeyID: id, Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(sk, c))})
	}
	r.Sigs = sigs
	out, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// signV1Carrying signs a v1 document that carries the fields a v1 envelope has
// no place for. It is what an older build wrote when it was handed a roster with
// an epoch; the signature is real, so the verifier cannot refuse it on that.
func signV1Carrying(t *testing.T, sk ed25519.PrivateKey, r *Roster, epoch uint64, recovery bool) []byte {
	t.Helper()
	r.RosterV = 0
	r.Epoch, r.Recovery = epoch, recovery
	r.Sig, r.Sigs = "", nil
	if r.IssuedAt == "" {
		r.IssuedAt = "2026-12-01T00:00:00Z"
	}
	for i := range r.Nodes {
		if r.Nodes[i].Listen == nil {
			r.Nodes[i].Listen = []string{}
		}
	}
	sb, err := signingBytes(r)
	if err != nil {
		t.Fatal(err)
	}
	c, err := canonicalForSignature(sb)
	if err != nil {
		t.Fatal(err)
	}
	r.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(sk, c))
	out, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Item 1: the v1 exception is one signature, and a v1 document carries no
// epoch. A v1 document that carries one is refused as itself - not reinterpreted
// as a version that raised the epoch - and the signer drops the fields rather
// than writing a document no verifier may accept.
func TestAV1RosterCarryingAnEpochIsRefused(t *testing.T) {
	k := newV2Keys(t)
	base := signV1(t, k, baseRoster("b"), nil)
	s := seedStore(t, t.TempDir(), Keyring{Captain: k.kr.Captain}, base)

	prev, err := Hash(base)
	if err != nil {
		t.Fatal(err)
	}
	crafted := signV1Carrying(t, k.cap, &Roster{Seq: 2, Prev: prev, Nodes: []Node{{ID: "a"}, {ID: "c"}}}, 7, false)
	if _, err := Verify(crafted, Keyring{Captain: k.kr.Captain}); err == nil {
		t.Fatal("Verify accepted a v1 document carrying epoch 7")
	}
	ok, err := s.Install(crafted, nil)
	if ok || err == nil || !strings.Contains(err.Error(), "v1 roster") || !strings.Contains(err.Error(), "epoch") {
		t.Fatalf("installing a v1 roster carrying epoch 7 = (%v, %v); want a refusal naming the v1 envelope and the epoch", ok, err)
	}
	if s.Seq() != 1 {
		t.Fatalf("the refused v1 roster moved the node to seq %d", s.Seq())
	}

	// And a signer handed the fields writes a v1 document without them.
	raw, err := SignV1(&Roster{Nodes: []Node{{ID: "a"}}, Epoch: 3, Recovery: true}, k.cap, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Epoch != 0 || got.Recovery {
		t.Fatalf("SignV1 wrote epoch %d, recovery %v into a v1 document", got.Epoch, got.Recovery)
	}
}

// Item 2: two labels are not two keys. A node that pins one public key under two
// key ids would satisfy the two-signature rule with one signature, so the
// verifier counts key material and names both labels when they collapse.
func TestAQuorumOfLabelsIsNotAQuorumOfKeys(t *testing.T) {
	k := newV2Keys(t)
	collapsed := Keyring{Captain: k.kr.Captain, Mate: k.kr.Captain}
	raw, err := Sign(baseRoster("b"), []Signer{
		{KeyID: KeyCaptain, Key: k.cap},
		{KeyID: KeyMate, Key: k.cap},
	}, nil, nil)
	if err != nil {
		t.Fatalf("signing one key under two labels: %v", err)
	}
	if _, err := Verify(raw, collapsed); err == nil {
		t.Fatal("a roster whose two labels verify under one key was accepted")
	} else if !strings.Contains(err.Error(), "same key") || !strings.Contains(err.Error(), KeyCaptain) || !strings.Contains(err.Error(), KeyMate) {
		t.Fatalf("refusal = %v; want it to name both labels and the one key behind them", err)
	}
	// Two real keys still pass, so the rule refuses the collapse only.
	good := signV2(t, k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	if _, err := Verify(good, k.kr); err != nil {
		t.Fatalf("the routine pair was refused: %v", err)
	}
}

// Item 3: a node with no roster names the sequence it bootstraps from, and
// refuses a document that does not sit there. Without it, a fresh node takes a
// document at any sequence whose epoch matches genesis, which is a node started
// somewhere in a chain it never held.
func TestAFreshNodeRefusesAnArbitraryChainPosition(t *testing.T) {
	k := newV2Keys(t)
	v1 := signV2(t, k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	v2 := signV2(t, k, baseRoster("c"), []string{KeyCaptain, KeyMate}, v1)
	v3 := signV2(t, k, baseRoster("d"), []string{KeyCaptain, KeyMate}, v2)

	s, err := OpenStore(t.TempDir(), k.kr)
	if err != nil {
		t.Fatal(err)
	}
	ok, ierr := s.Install(v3, nil)
	if ok || ierr == nil || !strings.Contains(ierr.Error(), "bootstraps from seq 1") {
		t.Fatalf("a fresh node installed a document at seq 3 = (%v, %v); want a refusal naming the sequence it bootstraps from", ok, ierr)
	}
	if s.Seq() != 0 {
		t.Fatalf("the refused document moved the fresh node to seq %d", s.Seq())
	}

	// A node joining an existing chain names the sequence it joins.
	if err := s.SetBootstrapSeq(3); err != nil {
		t.Fatalf("naming the bootstrap sequence: %v", err)
	}
	if ok, err := s.Install(v3, nil); !ok || err != nil {
		t.Fatalf("a document at the named bootstrap sequence was refused: ok=%v err=%v", ok, err)
	}
	var rec BootstrapRoot
	if err := fsutil.ReadJSON(filepath.Join(s.dir, "bootstrap.json"), &rec); err != nil {
		t.Fatalf("the bootstrap record: %v", err)
	}
	if rec.Seq != 3 || rec.Hash != mustHash(v3) {
		t.Fatalf("the bootstrap record names seq %d hash %s, want seq 3 and %s", rec.Seq, rec.Hash, mustHash(v3))
	}

	// Not the genesis, and no predecessor named: refused even at the named
	// sequence, because a document at seq 2 with an empty prev is a root that
	// pretends a chain below it never existed.
	s2, err := OpenStore(t.TempDir(), k.kr)
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.SetBootstrapSeq(2); err != nil {
		t.Fatal(err)
	}
	rootless := resignV2(t, k, &Roster{Seq: 2, Nodes: []Node{{ID: "a"}, {ID: "z"}}}, KeyCaptain, KeyMate)
	if ok, err := s2.Install(rootless, nil); ok || err == nil || !strings.Contains(err.Error(), "no predecessor") {
		t.Fatalf("a rootless document at the named bootstrap sequence = (%v, %v); want a refusal naming the missing predecessor", ok, err)
	}
}

// Item 4: a signature is not an acceptance. A current.json that verifies but has
// no copy at its sequence in history was never installed here, and both open
// paths refuse it as an orphan.
func TestACurrentFileThatWasNeverInstalledIsRefused(t *testing.T) {
	k := newV2Keys(t)
	raw := signV2(t, k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "roster"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "roster", "current.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(dir, k.kr); err == nil || !strings.Contains(err.Error(), "orphan") {
		t.Fatalf("a current.json with no history copy opened: %v; want a refusal naming the orphan", err)
	}
	if _, err := OpenStoreReadOnly(dir, k.kr); err == nil || !strings.Contains(err.Error(), "orphan") {
		t.Fatalf("the read-only open stepped over a current.json with no history copy: %v", err)
	}

	// The same document, installed, opens: the difference is the history copy
	// the install wrote, not the signature.
	s := seedStore(t, t.TempDir(), k.kr, raw)
	if s.Seq() != 1 {
		t.Fatalf("the installed document opened at seq %d", s.Seq())
	}
}
