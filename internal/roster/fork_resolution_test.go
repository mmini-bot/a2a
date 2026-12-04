package roster

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// forkChain is a v2 roster history with two branches from one parent.
type forkChain struct {
	pub     ed25519.PublicKey
	matePub ed25519.PublicKey
	captain ed25519.PrivateKey
	mate    ed25519.PrivateKey
	parent  []byte // seq 1
	a       []byte // seq 2, branch A
	b       []byte // seq 2, branch B
}

func newForkChain(t *testing.T) *forkChain {
	t.Helper()
	captainPub, captain, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	matePub, mate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &forkChain{pub: captainPub, matePub: matePub, captain: captain, mate: mate}
	signers := []Signer{{KeyID: KeyCaptain, Key: captain}, {KeyID: KeyMate, Key: mate}}
	parent, err := Sign(&Roster{Nodes: []Node{{ID: "a"}, {ID: "x"}}}, signers, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.parent = parent
	c.a, err = Sign(&Roster{Nodes: []Node{{ID: "a"}, {ID: "branch-a"}}}, signers, parent, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.b, err = Sign(&Roster{Nodes: []Node{{ID: "a"}, {ID: "branch-b"}}}, signers, parent, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// next builds a seq-3 roster continuing prev with the given supersedes list and
// epoch. An empty supersedes leaves the member out entirely.
func (c *forkChain) next(t *testing.T, prev []byte, id string, supersedes []string, epoch uint64) []byte {
	t.Helper()
	signers := []Signer{{KeyID: KeyCaptain, Key: c.captain}, {KeyID: KeyMate, Key: c.mate}}
	r := &Roster{Nodes: []Node{{ID: "a"}, {ID: id}}, Supersedes: supersedes, Epoch: epoch}
	raw, err := Sign(r, signers, prev, nil)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func forkStore(t *testing.T, c *forkChain, first, second []byte) *Store {
	t.Helper()
	s, err := OpenStore(t.TempDir(), Keyring{Captain: c.pub, Mate: c.matePub})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Install(c.parent, nil); !ok || err != nil {
		t.Fatalf("parent: %v %v", ok, err)
	}
	if ok, err := s.Install(first, nil); !ok || err != nil {
		t.Fatalf("first branch: %v %v", ok, err)
	}
	if _, err := s.Install(second, nil); !errors.Is(err, ErrFork) {
		t.Fatalf("second branch: got %v, want ErrFork", err)
	}
	return s
}

// A node that has seen a fork refuses every roster that does not name both
// branch tips as superseded, whichever branch arrived first, and accepts the
// one that does.
func TestForkIsRefusedUntilARosterSupersedesBothTips(t *testing.T) {
	c := newForkChain(t)
	ha, _ := Hash(c.a)
	hb, _ := Hash(c.b)
	tips := []string{ha, hb}

	// Opposite orders to two nodes: whichever branch each holds, it has seen
	// the fork between the same two tips.
	n1 := forkStore(t, c, c.a, c.b)
	n2 := forkStore(t, c, c.b, c.a)
	for name, n := range map[string]*Store{"a-then-b": n1, "b-then-a": n2} {
		f := n.Fork()
		if f == nil {
			t.Fatalf("%s: no fork recorded", name)
		}
		if got := f.Set(); !got[ha] || !got[hb] {
			t.Fatalf("%s: fork tips are %v, want both %s and %s", name, f.Hashes, ha, hb)
		}
	}

	// A roster that continues one branch and says nothing about the fork is
	// refused by both: accepting it would pick a side silently.
	hiddenA := c.next(t, c.a, "hidden-a", nil, 0)
	hiddenB := c.next(t, c.b, "hidden-b", nil, 0)
	for _, tc := range []struct {
		name string
		n    *Store
		raw  []byte
	}{{"a-then-b continues a", n1, hiddenA}, {"b-then-a continues b", n2, hiddenB}} {
		ok, err := tc.n.Install(tc.raw, nil)
		if ok || !errors.Is(err, ErrFork) {
			t.Fatalf("%s: a roster hiding the fork was accepted: ok=%v err=%v", tc.name, ok, err)
		}
		if !strings.Contains(err.Error(), ha) || !strings.Contains(err.Error(), hb) {
			t.Errorf("%s: the refusal does not name both branch tips: %v", tc.name, err)
		}
		if tc.n.Seq() != 2 {
			t.Errorf("%s: current moved to seq %d", tc.name, tc.n.Seq())
		}
		if tc.n.Fork() == nil {
			t.Errorf("%s: the fork record was cleared by a refused roster", tc.name)
		}
	}

	// Naming only one tip is not a resolution either.
	oneTip := c.next(t, c.a, "half", []string{ha}, 0)
	if _, err := n1.Install(oneTip, nil); !errors.Is(err, ErrFork) {
		t.Fatalf("a roster naming one tip was accepted: %v", err)
	}
	// Nor is the right supersedes at a different epoch.
	wrongEpoch := c.next(t, c.a, "epoch", tips, 1)
	if _, err := n1.Install(wrongEpoch, nil); !errors.Is(err, ErrFork) {
		t.Fatalf("a roster resolving at another epoch was accepted: %v", err)
	}
	// Nor a roster built on neither tip.
	otherParent := c.next(t, c.parent, "elsewhere", tips, 0)
	if _, err := n1.Install(otherParent, nil); !errors.Is(err, ErrFork) {
		t.Fatalf("a roster built on neither tip was accepted: %v", err)
	}

	// A third node holds B and is resolved by a roster carried to it, not
	// offered as a file: carriage is data, and a data path must not become a
	// way around the rule.
	n3 := forkStore(t, c, c.b, c.a)
	res := c.next(t, c.a, "merged", tips, 0)
	if n, err := n3.InstallSegment([][]byte{res}); n != 1 || err != nil {
		t.Fatalf("carrying the resolution: got %d, %v", n, err)
	}
	if n3.Seq() != 3 || n3.Fork() != nil {
		t.Fatalf("after a carried resolution: seq %d, fork %v", n3.Seq(), n3.Fork() != nil)
	}

	// The resolution: same epoch, both tips, built on branch A. Node 1 already
	// holds A; node 2 holds B and must jump branches, which is the point.
	for name, n := range map[string]*Store{"a-then-b": n1, "b-then-a": n2} {
		ok, err := n.Install(res, nil)
		if !ok || err != nil {
			t.Fatalf("%s: the resolving roster was refused: ok=%v err=%v", name, ok, err)
		}
		if n.Seq() != 3 || n.Fork() != nil {
			t.Fatalf("%s: after resolving: seq %d, fork %v", name, n.Seq(), n.Fork() != nil)
		}
		cur, raw := n.Current()
		if h, _ := Hash(raw); h != mustHash(res) || cur.Supersedes == nil {
			t.Fatalf("%s: current is not the resolving roster", name)
		}
		if got := n.Resolutions(); len(got) != 1 || got[0].Seq != 2 || !containsStr(got[0].Tips, ha) || !containsStr(got[0].Tips, hb) {
			t.Fatalf("%s: the resolution was not recorded: %+v", name, got)
		}
	}

	// After a resolution the chain continues normally from the merged roster:
	// both nodes accept the same seq 4.
	next4 := c.next(t, res, "after", nil, 0)
	for name, n := range map[string]*Store{"a-then-b": n1, "b-then-a": n2} {
		if ok, err := n.Install(next4, nil); !ok || err != nil {
			t.Fatalf("%s: seq 4 after the resolution: %v %v", name, ok, err)
		}
		if n.Seq() != 4 {
			t.Fatalf("%s: seq %d after seq 4", name, n.Seq())
		}
	}

	// The node that jumped branches walks its history with the jump explained,
	// not as damage: the archived tip is still there to be compared.
	versions, problems, err := n2.VerifiedHistory()
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) == 0 {
		t.Fatal("no authenticated history")
	}
	var unexplained []string
	for _, p := range problems {
		if !p.Explained {
			unexplained = append(unexplained, p.Reason)
		}
	}
	if len(unexplained) > 0 {
		t.Fatalf("the resolved fork reads as damage: %v", unexplained)
	}
	sup, err := os.ReadDir(filepath.Join(n2.dir, "superseded"))
	if err != nil || len(sup) != 1 {
		t.Fatalf("the superseded tip was not archived: %v %v", sup, err)
	}
	b, err := os.ReadFile(filepath.Join(n2.dir, "superseded", sup[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := Hash(b); h != hb {
		t.Errorf("the archived tip is %s, want branch B %s", h, hb)
	}
	if !bytes.Contains(b, []byte("branch-b")) {
		t.Error("the archived file is not branch B")
	}
}

// installPlan's fork rules are reached through Install, so this test protects
// the same behaviour one layer down: a roster above the fork's seq that is not
// a resolution is refused rather than treated as an ordinary successor.
func TestForkRefusalNamesBothTips(t *testing.T) {
	c := newForkChain(t)
	n1 := forkStore(t, c, c.a, c.b)
	ok, err := n1.Install(c.next(t, c.a, "plain", nil, 0), nil)
	if ok || err == nil {
		t.Fatal("a plain successor of the held branch was accepted while the fork stands")
	}
	ha, _ := Hash(c.a)
	hb, _ := Hash(c.b)
	if !strings.Contains(err.Error(), ha) || !strings.Contains(err.Error(), hb) {
		t.Errorf("the refusal does not name both tips: %v", err)
	}
}

// A divergent version from a branch that is behind still raises the hard stop,
// and the record is made against the version this node stands on so that a
// roster above it can still resolve it. Recording it at the lower seq would
// leave the node with no seq above the record to accept.
func TestAForkFromABehindBranchIsStillResolvable(t *testing.T) {
	c := newForkChain(t)
	s, err := OpenStore(t.TempDir(), Keyring{Captain: c.pub, Mate: c.matePub})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Install(c.parent, nil); !ok || err != nil {
		t.Fatalf("parent: %v %v", ok, err)
	}
	if ok, err := s.Install(c.a, nil); !ok || err != nil {
		t.Fatalf("branch a: %v %v", ok, err)
	}
	a3 := c.next(t, c.a, "a3", nil, 0)
	if ok, err := s.Install(a3, nil); !ok || err != nil {
		t.Fatalf("a3: %v %v", ok, err)
	}
	behind := c.next(t, c.parent, "behind", nil, 0) // seq 2, a different seq-2 version
	if _, err := s.Install(behind, nil); !errors.Is(err, ErrFork) {
		t.Fatalf("a divergent seq 2 gave %v, want ErrFork", err)
	}
	f := s.Fork()
	ha3, hb := mustHash(a3), mustHash(behind)
	if f == nil || f.Seq != 3 || !containsStr(f.Hashes, ha3) || !containsStr(f.Hashes, hb) {
		t.Fatalf("fork record is %+v, want seq 3 with both %s and %s", f, ha3, hb)
	}
	res := c.next(t, a3, "resolved", []string{ha3, hb}, 0)
	if ok, err := s.Install(res, nil); !ok || err != nil {
		t.Fatalf("the resolution above the recorded seq was refused: %v %v", ok, err)
	}
	if s.Seq() != 4 || s.Fork() != nil {
		t.Fatalf("after resolving: seq %d, fork %v", s.Seq(), s.Fork() != nil)
	}
}
