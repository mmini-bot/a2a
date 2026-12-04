package roster

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

func TestChainAndFork(t *testing.T) {
	pub, sk, _ := ed25519.GenerateKey(rand.Reader)
	v1, err := SignV1(&Roster{Nodes: []Node{{ID: "a"}}}, sk, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	v2, _ := SignV1(&Roster{Nodes: []Node{{ID: "a"}, {ID: "b"}}}, sk, v1, nil)
	v3, _ := SignV1(&Roster{Nodes: []Node{{ID: "a"}, {ID: "c"}}}, sk, v2, nil)
	v2x, _ := SignV1(&Roster{Nodes: []Node{{ID: "z"}}}, sk, v1, nil)

	s := seedStore(t, t.TempDir(), Keyring{Captain: pub}, v1)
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
	bad, _ := SignV1(&Roster{}, other, v3, nil)
	if _, err := s.Install(bad, nil); err == nil {
		t.Fatal("roster signed by another key accepted")
	}
}

// The roster is decoded by the same parser that canonicalises it: a member
// name that is not an exact match is refused, not folded onto a field.
func TestParseRefusesAliasedMemberNames(t *testing.T) {
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	raw, err := SignV1(&Roster{Nodes: []Node{{ID: "a"}}}, sk, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(raw); err != nil {
		t.Fatalf("the signed roster was refused: %v", err)
	}
	for _, c := range []struct{ name, from, to, want string }{
		{"a member name in another case", `"schema": 1`, `"Schema": 1`, `unknown field "Schema"`},
		{"a node's member name in another case", `"sign_key"`, `"Sign_Key"`, `unknown field "Sign_Key"`},
		{"a member name used twice", `"schema": 1`, `"schema": 1, "schema": 1`, "duplicate member name"},
	} {
		aliased := []byte(strings.Replace(string(raw), c.from, c.to, 1))
		if string(aliased) == string(raw) {
			t.Fatalf("%s: the roster bytes do not contain %q", c.name, c.from)
		}
		if _, err := Parse(aliased); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: Parse returned %v, want an error saying %q", c.name, err, c.want)
		}
	}
}
