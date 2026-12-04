package roster

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

func TestChainAndFork(t *testing.T) {
	pub, sk, _ := ed25519.GenerateKey(rand.Reader)
	v1, err := Sign(&Roster{Nodes: []Node{{ID: "a"}}}, sk, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	v2, _ := Sign(&Roster{Nodes: []Node{{ID: "a"}, {ID: "b"}}}, sk, v1, nil)
	v3, _ := Sign(&Roster{Nodes: []Node{{ID: "a"}, {ID: "c"}}}, sk, v2, nil)
	v2x, _ := Sign(&Roster{Nodes: []Node{{ID: "z"}}}, sk, v1, nil)

	s, err := OpenStore(t.TempDir(), pub)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Install(v1, nil); !ok || err != nil {
		t.Fatalf("v1: %v %v", ok, err)
	}
	if _, err := s.Install(v3, nil); err == nil {
		t.Fatal("v3 accepted across a gap with no fetch")
	}
	fetch := func(seq uint64) ([]byte, error) { return v2, nil }
	if ok, err := s.Install(v3, fetch); !ok || err != nil {
		t.Fatalf("v3 with chain: %v %v", ok, err)
	}
	if _, err := s.Install(v2x, nil); !errors.Is(err, ErrFork) {
		t.Fatalf("fork not detected: %v", err)
	}
	if s.Fork() == nil || s.Seq() != 3 {
		t.Fatal("fork not recorded or current changed")
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	bad, _ := Sign(&Roster{}, other, v3, nil)
	if _, err := s.Install(bad, nil); err == nil {
		t.Fatal("roster signed by another key accepted")
	}
}
