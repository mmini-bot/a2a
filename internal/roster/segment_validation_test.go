package roster

// Batch eleven, item 5: a carried roster must be held to the same rules as a
// roster offered as a file.
//
// Store.InstallSegment checked only endpoints before publishing, while Install
// (through Verify) also checked limits and agent assignments. A correctly
// signed, correctly linked successor that assigns one agent to two nodes was
// refused on the direct path and accepted inside a segment. And the segment
// path filtered out any version at or below the current seq before comparing
// hashes, so a competing roster at the current sequence raised a fork when it
// arrived directly and was silently ignored when it arrived carried.

import (
	"errors"
	"strings"
	"testing"
)

// Same content, so the two paths produce the same sentence.
func TestASegmentIsHeldToTheSameAgentRuleAsADirectInstall(t *testing.T) {
	k := newV2Keys(t)
	base := signV2(t, k, &Roster{Nodes: []Node{{ID: "a"}, {ID: "b"}}}, []string{KeyCaptain, KeyMate}, nil)
	dup := signV2(t, k, &Roster{Nodes: []Node{
		{ID: "a", Agents: []string{"claude"}},
		{ID: "b", Agents: []string{"claude"}},
	}}, []string{KeyCaptain, KeyMate}, base)

	direct, err := OpenStore(t.TempDir(), k.kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := direct.Install(base, nil); !ok || err != nil {
		t.Fatalf("base: %v %v", ok, err)
	}
	_, directErr := direct.Install(dup, nil)
	if directErr == nil {
		t.Fatal("a roster assigning one agent to two nodes was installed directly")
	}
	if direct.Seq() != 1 {
		t.Errorf("the refused roster became current (seq %d)", direct.Seq())
	}

	carried := seedStore(t, t.TempDir(), k.kr, base)
	n, segmentErr := carried.InstallSegment([][]byte{dup})
	if segmentErr == nil {
		t.Fatal("the same roster was installed when it arrived inside a segment")
	}
	if n != 0 {
		t.Errorf("the refused segment installed %d version(s)", n)
	}
	if carried.Seq() != 1 {
		t.Errorf("the refused segment became current (seq %d)", carried.Seq())
	}
	if got, want := strings.TrimPrefix(segmentErr.Error(), "roster segment: "), directErr.Error(); got != want {
		t.Fatalf("the two paths refuse the same roster differently:\n direct:  %s\n carried: %s", want, got)
	}
}

// The limits block is held to the same rule on both paths.
func TestASegmentIsHeldToTheSameLimitsRuleAsADirectInstall(t *testing.T) {
	k := newV2Keys(t)
	base := signV2(t, k, &Roster{Nodes: []Node{{ID: "a"}, {ID: "b"}}}, []string{KeyCaptain, KeyMate}, nil)
	bad := signV2(t, k, &Roster{Nodes: []Node{{ID: "a"}, {ID: "b"}}, Limits: &Limits{SenderRPS: 100001}},
		[]string{KeyCaptain, KeyMate}, base)

	direct, err := OpenStore(t.TempDir(), k.kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := direct.Install(base, nil); !ok || err != nil {
		t.Fatalf("base: %v %v", ok, err)
	}
	_, directErr := direct.Install(bad, nil)
	if directErr == nil {
		t.Fatal("a roster with an unusable limits block was installed directly")
	}

	carried := seedStore(t, t.TempDir(), k.kr, base)
	if n, err := carried.InstallSegment([][]byte{bad}); err == nil || n != 0 {
		t.Fatalf("the same roster arrived inside a segment: installed %d, err %v", n, err)
	} else if got, want := strings.TrimPrefix(err.Error(), "roster segment: "), directErr.Error(); got != want {
		t.Fatalf("the two paths refuse the same roster differently:\n direct:  %s\n carried: %s", want, got)
	}
}

// A competing roster at the current sequence is a fork whichever way it
// arrives: the comparison is one function, not two.
func TestACompetingRosterAtTheCurrentSeqIsAForkWhicheverWayItArrives(t *testing.T) {
	c := newForkChain(t)
	kr := Keyring{Captain: c.pub, Mate: c.matePub}
	ha, hb := mustHash(c.a), mustHash(c.b)

	t.Run("direct", func(t *testing.T) {
		s, err := OpenStore(t.TempDir(), kr)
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
			t.Fatalf("the competing version gave %v, want ErrFork", err)
		}
		assertFork(t, s, ha, hb)
	})

	t.Run("carried", func(t *testing.T) {
		s, err := OpenStore(t.TempDir(), kr)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := s.Install(c.parent, nil); !ok || err != nil {
			t.Fatalf("parent: %v %v", ok, err)
		}
		if ok, err := s.Install(c.a, nil); !ok || err != nil {
			t.Fatalf("branch a: %v %v", ok, err)
		}
		if n, err := s.InstallSegment([][]byte{c.b}); !errors.Is(err, ErrFork) {
			t.Fatalf("a carried competing version gave %d, %v; want ErrFork", n, err)
		}
		assertFork(t, s, ha, hb)
	})

	// A carried copy of the version the node already holds is not a fork: it
	// is the same version.
	t.Run("same content carried", func(t *testing.T) {
		s, err := OpenStore(t.TempDir(), kr)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := s.Install(c.parent, nil); !ok || err != nil {
			t.Fatalf("parent: %v %v", ok, err)
		}
		if ok, err := s.Install(c.a, nil); !ok || err != nil {
			t.Fatalf("branch a: %v %v", ok, err)
		}
		if n, err := s.InstallSegment([][]byte{c.a}); err != nil || n != 0 {
			t.Fatalf("carrying the version the node holds: %d, %v; want 0, nil", n, err)
		}
		if f := s.Fork(); f != nil {
			t.Fatalf("the same version carried raised a fork: %+v", f)
		}
		if s.Seq() != 2 {
			t.Fatalf("current is seq %d", s.Seq())
		}
	})
}

// assertFork checks the hard stop was recorded against the version the node
// holds, naming both tips, and that the current roster did not move.
func assertFork(t *testing.T, s *Store, want ...string) {
	t.Helper()
	f := s.Fork()
	if f == nil {
		t.Fatal("no fork was recorded")
	}
	for _, h := range want {
		if !containsStr(f.Hashes, h) {
			t.Fatalf("the fork record %v does not name %s", f.Hashes, h)
		}
	}
	if s.Seq() != 2 {
		t.Fatalf("current moved to seq %d", s.Seq())
	}
}
