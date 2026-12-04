// The epoch rule is one decision, applied by one function (checkTransition,
// reached through TransitionProblem). It must not depend on how the caller
// obtained the roster: the installer hands it a roster whose Signers were
// filled by the verifier, while a reader that re-derives the chain from the
// bytes on disk parses without verifying, so Signers is empty. Reading the
// signer set from the signed document (Sigs) makes both callers agree.

package roster

import (
	"strings"
	"testing"
)

// The exact shape a real host exposed: seq 2 is a recovery roster, mate plus
// the offline key, epoch one. The installer accepted it. A reader that parses
// the same bytes without verifying must reach the same verdict.
func TestTransitionProblemClassifiesSignersFromTheDocument(t *testing.T) {
	k := newV2Keys(t)
	base := signV2(t, k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	rec := signV2(t, k, &Roster{Nodes: baseRoster("c").Nodes, Epoch: 1, Recovery: true},
		[]string{KeyMate, KeyRecovery}, base)

	// The daemon's answer, through the store: accepted.
	s, err := OpenStore(t.TempDir(), k.kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Install(base, nil); !ok || err != nil {
		t.Fatalf("base: ok=%v err=%v", ok, err)
	}
	if ok, err := s.Install(rec, nil); !ok || err != nil {
		t.Fatalf("the installer refused the recovery roster: ok=%v err=%v", ok, err)
	}

	// The reader's answer, over the same bytes: Parse leaves Signers empty, so
	// a decision that looked only at Signers would call this the routine pair.
	b, err := Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(rec)
	if err != nil {
		t.Fatal(err)
	}
	if c.Signers != nil {
		t.Fatalf("Parse filled Signers (%v); this test is only meaningful when it does not", c.Signers)
	}
	if err := TransitionProblem(b, c); err != nil {
		t.Fatalf("re-deriving the stored chain disagrees with the installer: %v", err)
	}
}

// The routine pair may not raise the epoch, and the same refusal must come
// from both the store and the parsed-bytes decision.
func TestStoreRefusesRoutinePairRaisingTheEpoch(t *testing.T) {
	k := newV2Keys(t)
	base := signV2(t, k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	bump := signV2(t, k, &Roster{Nodes: baseRoster("c").Nodes, Epoch: 1},
		[]string{KeyCaptain, KeyMate}, base)

	s, err := OpenStore(t.TempDir(), k.kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Install(base, nil); !ok || err != nil {
		t.Fatalf("base: ok=%v err=%v", ok, err)
	}
	if _, err := s.Install(bump, nil); err == nil {
		t.Fatal("the store accepted a routine-pair roster that raised the epoch")
	} else if !strings.Contains(err.Error(), "only the offline recovery key may raise") {
		t.Errorf("store refusal = %v; want it to name the recovery key", err)
	}

	b, _ := Parse(base)
	c, _ := Parse(bump)
	if err := TransitionProblem(b, c); err == nil {
		t.Fatal("the parsed-bytes decision accepted a routine-pair roster that raised the epoch")
	}
}

// A recovery roster is accepted once; its replay carries the same epoch and is
// refused. This is the negative half of the recovery rule, on the same chain
// the reproduction uses.
func TestRecoveryRosterIsAcceptedOnceAndItsReplayRefused(t *testing.T) {
	k := newV2Keys(t)
	base := signV2(t, k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	rec := signV2(t, k, &Roster{Nodes: baseRoster("c").Nodes, Epoch: 1, Recovery: true},
		[]string{KeyMate, KeyRecovery}, base)

	s, err := OpenStore(t.TempDir(), k.kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Install(base, nil); !ok || err != nil {
		t.Fatalf("base: ok=%v err=%v", ok, err)
	}
	if ok, err := s.Install(rec, nil); !ok || err != nil {
		t.Fatalf("the recovery roster: ok=%v err=%v", ok, err)
	}
	replay := signV2(t, k, &Roster{Nodes: baseRoster("d").Nodes, Epoch: 1, Recovery: true},
		[]string{KeyMate, KeyRecovery}, rec)
	if _, err := s.Install(replay, nil); err == nil {
		t.Fatal("a replayed recovery roster was accepted")
	} else if !strings.Contains(err.Error(), "not greater") {
		t.Errorf("replay refusal = %v; want it to say the epoch is not greater", err)
	}
	cur, _ := s.Current()
	if cur.Seq != 2 || cur.Epoch != 1 {
		t.Fatalf("the refused replay moved the store: seq=%d epoch=%d", cur.Seq, cur.Epoch)
	}
}

// Two chains with identical sequence numbers, identical epochs and identical
// recovery flags; only the keys that signed the middle version differ. The one
// the offline key signed is accepted, the routine pair claiming recovery is
// refused. This isolates the signer rule from the sequence numbers.
func TestOnlyTheSignerSetDecidesTheChain(t *testing.T) {
	k := newV2Keys(t)
	base := signV2(t, k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)

	mk := func(ids []string) []byte {
		return signV2(t, k, &Roster{Nodes: baseRoster("c").Nodes, Epoch: 1, Recovery: true}, ids, base)
	}
	good := mk([]string{KeyMate, KeyRecovery})
	bad := mk([]string{KeyCaptain, KeyMate})

	if _, err := Verify(good, k.kr); err != nil {
		t.Fatalf("the recovery-signed roster does not verify: %v", err)
	}
	if _, err := Verify(bad, k.kr); err == nil {
		t.Fatal("the routine pair claiming recovery:true was verified")
	}

	install := func(cand []byte) error {
		s, err := OpenStore(t.TempDir(), k.kr)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := s.Install(base, nil); !ok || err != nil {
			t.Fatalf("base: ok=%v err=%v", ok, err)
		}
		_, err = s.Install(cand, nil)
		return err
	}
	if err := install(good); err != nil {
		t.Fatalf("the chain signed by mate+recovery was refused: %v", err)
	}
	if err := install(bad); err == nil {
		t.Fatal("the chain whose middle version the routine pair signed was accepted")
	}

	b, _ := Parse(base)
	g, _ := Parse(good)
	bd, _ := Parse(bad)
	if err := TransitionProblem(b, g); err != nil {
		t.Fatalf("the parsed-bytes decision refused the good chain: %v", err)
	}
	if err := TransitionProblem(b, bd); err == nil {
		t.Fatal("the parsed-bytes decision accepted the bad chain")
	}
}
