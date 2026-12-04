package roster

// Batch eleven, item 4: fork resolution must not bypass the epoch rule.
//
// resolvesFork required the resolution to carry the epoch the fork was recorded
// at, and commit published the resolution without running checkTransition. So a
// resolution signed by mate + the offline recovery key could change membership
// at an unchanged epoch - the one thing the epoch rule exists to make
// impossible, because a recovery roster is accepted exactly once and only by
// raising the epoch.
//
// The signer policy applies to a resolution as it applies to any roster: at the
// recorded epoch the routine pair (captain + mate) signs it; if the offline key
// signed it, it raises the epoch by one, like any other recovery roster.

import (
	"errors"
	"strings"
	"testing"
)

// epochChain is a v2 history with two branches from a common parent at epoch 0,
// plus the signers needed to build resolutions of every shape.
type epochChain struct {
	k      v2keys
	parent []byte
	a, b   []byte
	ha, hb string
}

func newEpochChain(t *testing.T) *epochChain {
	t.Helper()
	c := &epochChain{k: newV2Keys(t)}
	nodes := func(id string) []Node { return []Node{{ID: "a"}, {ID: id}} }
	c.parent = signV2(t, c.k, &Roster{Nodes: nodes("x")}, []string{KeyCaptain, KeyMate}, nil)
	c.a = signV2(t, c.k, &Roster{Nodes: nodes("branch-a")}, []string{KeyCaptain, KeyMate}, c.parent)
	c.b = signV2(t, c.k, &Roster{Nodes: nodes("branch-b")}, []string{KeyCaptain, KeyMate}, c.parent)
	c.ha, c.hb = mustHash(c.a), mustHash(c.b)
	return c
}

// storeOnFork installs parent, branch A and branch B, which raises the fork
// record the resolution has to end.
func (c *epochChain) storeOnFork(t *testing.T) *Store {
	t.Helper()
	s, err := OpenStore(t.TempDir(), c.k.kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Install(c.parent, nil); !ok || err != nil {
		t.Fatalf("parent: %v %v", ok, err)
	}
	if ok, err := s.Install(c.a, nil); !ok || err != nil {
		t.Fatalf("branch a: %v %v", ok, err)
	}
	if _, err := s.Install(c.b, nil); !errors.Is(err, ErrFork) {
		t.Fatalf("branch b: %v, want ErrFork", err)
	}
	return s
}

// resolution builds a roster that ends the recorded fork, carrying the epoch
// and the signer set the caller names.
func (c *epochChain) resolution(t *testing.T, epoch uint64, recovery bool, ids []string) []byte {
	t.Helper()
	r := &Roster{Nodes: []Node{{ID: "a"}, {ID: "merged"}}, Supersedes: []string{c.ha, c.hb},
		Epoch: epoch, Recovery: recovery}
	return signV2(t, c.k, r, ids, c.a)
}

// A resolution at the recorded epoch signed by mate + recovery is refused: the
// offline key signed it, so it must raise the epoch like every other recovery
// roster.
func TestAResolutionAtTheRecordedEpochNeedsTheRoutinePair(t *testing.T) {
	c := newEpochChain(t)
	s := c.storeOnFork(t)
	flat := c.resolution(t, 0, true, []string{KeyMate, KeyRecovery})
	ok, err := s.Install(flat, nil)
	if ok || err == nil {
		t.Fatalf("a recovery-signed resolution at the recorded epoch was accepted: ok=%v err=%v", ok, err)
	}
	if !errors.Is(err, ErrFork) {
		t.Errorf("refusal = %v; want it to keep the fork standing", err)
	}
	if !strings.Contains(err.Error(), "epoch") {
		t.Errorf("refusal = %v; want it to name the epoch rule", err)
	}
	if s.Seq() != 2 || s.Fork() == nil {
		t.Fatalf("the refused resolution moved the node: seq %d, fork %v", s.Seq(), s.Fork() != nil)
	}
}

// The same resolution signed by the routine pair at the recorded epoch is the
// one that ends the fork.
func TestAResolutionAtTheRecordedEpochSignedByTheRoutinePairIsAccepted(t *testing.T) {
	c := newEpochChain(t)
	s := c.storeOnFork(t)
	res := c.resolution(t, 0, false, []string{KeyCaptain, KeyMate})
	ok, err := s.Install(res, nil)
	if !ok || err != nil {
		t.Fatalf("the routine pair's resolution was refused: ok=%v err=%v", ok, err)
	}
	cur, _ := s.Current()
	if cur.Seq != 3 || cur.Epoch != 0 || s.Fork() != nil {
		t.Fatalf("after resolving: seq %d epoch %d fork %v", cur.Seq, cur.Epoch, s.Fork() != nil)
	}
}

// A recovery-signed resolution at the recorded epoch plus one ends the fork,
// and it is accepted once: the replay at the same epoch is refused as any
// recovery roster's replay is.
func TestARecoveryResolutionRaisesTheEpochAndIsAcceptedOnce(t *testing.T) {
	c := newEpochChain(t)
	s := c.storeOnFork(t)
	res := c.resolution(t, 1, true, []string{KeyMate, KeyRecovery})
	ok, err := s.Install(res, nil)
	if !ok || err != nil {
		t.Fatalf("the recovery resolution at epoch 1 was refused: ok=%v err=%v", ok, err)
	}
	cur, _ := s.Current()
	if cur.Seq != 3 || cur.Epoch != 1 || !cur.Recovery || s.Fork() != nil {
		t.Fatalf("after resolving: seq %d epoch %d recovery %v fork %v", cur.Seq, cur.Epoch, cur.Recovery, s.Fork() != nil)
	}

	// Offered again, the same bytes are already installed: nothing is
	// accepted a second time and no second resolution is recorded.
	ok, err = s.Install(res, nil)
	if ok || err != nil {
		t.Fatalf("the same resolution offered again: ok=%v err=%v; want (false, nil)", ok, err)
	}
	if n := len(s.Resolutions()); n != 1 {
		t.Fatalf("the resolution was recorded %d times", n)
	}

	// A later recovery roster at the same epoch - the replay of the recovery
	// path - is refused: its epoch is not greater than the one this node holds.
	replay := signV2(t, c.k, &Roster{Nodes: []Node{{ID: "a"}, {ID: "replay"}}, Epoch: 1, Recovery: true},
		[]string{KeyMate, KeyRecovery}, res)
	if ok, err := s.Install(replay, nil); ok || err == nil {
		t.Fatalf("a recovery roster replaying epoch 1 was accepted: ok=%v err=%v", ok, err)
	} else if !strings.Contains(err.Error(), "not greater") {
		t.Errorf("replay refusal = %v; want it to say the epoch is not greater", err)
	}
	if s.Seq() != 3 {
		t.Errorf("the refused replay moved the node to seq %d", s.Seq())
	}
}

// The routine pair may not raise the epoch to end a fork either: a resolution
// at the recorded epoch plus one is refused because only the recovery key may
// raise it.
func TestARoutineResolutionMayNotRaiseTheEpoch(t *testing.T) {
	c := newEpochChain(t)
	s := c.storeOnFork(t)
	bump := c.resolution(t, 1, false, []string{KeyCaptain, KeyMate})
	if ok, err := s.Install(bump, nil); ok || err == nil {
		t.Fatalf("a routine-pair resolution raising the epoch was accepted: ok=%v err=%v", ok, err)
	} else if !strings.Contains(err.Error(), "epoch") {
		t.Errorf("refusal = %v; want it to name the epoch rule", err)
	}
	if s.Seq() != 2 || s.Fork() == nil {
		t.Fatalf("the refused resolution moved the node: seq %d, fork %v", s.Seq(), s.Fork() != nil)
	}
}
