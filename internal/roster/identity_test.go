package roster

// Batch eleven, item 2: the fork hash must be the hash of what was signed.
//
// canonicalForSignature strips "sig" and "sigs" before verifying, while Hash
// ran over the whole document. So changing an unused envelope field on an
// installed roster changed its hash: the store then believed two copies of the
// same membership were competing and hard-stopped, and prev links could
// disagree between nodes that had installed different copies.
//
// One canonical form now serves both: the document without either signature
// member. A field no signature covers cannot change a roster's identity.

import (
	"encoding/json"
	"testing"
)

// withLegacySig re-marshals raw with the v1 "sig" member set to sig. A v2
// roster never reads that member, and no signature covers it.
func withLegacySig(t *testing.T, raw []byte, sig string) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("decoding the roster: %v", err)
	}
	m["sig"] = sig
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAnUnusedEnvelopeFieldDoesNotChangeARosterIdentity(t *testing.T) {
	k := newV2Keys(t)
	parent := signV2(t, k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	next := signV2(t, k, baseRoster("c"), []string{KeyCaptain, KeyMate}, parent)

	mod := withLegacySig(t, parent, "bm90LWEtc2lnbmF0dXJl")
	if string(mod) == string(parent) {
		t.Fatal("the fixture did not change the document")
	}

	// (a) the signatures still verify: the member is not signed
	if _, err := Verify(mod, k.kr); err != nil {
		t.Fatalf("the copy with the legacy member filled in no longer verifies: %v", err)
	}
	// (b) the identity is the same
	hp, err := Hash(parent)
	if err != nil {
		t.Fatal(err)
	}
	hm, err := Hash(mod)
	if err != nil {
		t.Fatal(err)
	}
	if hp != hm {
		t.Fatalf("the same membership has two hashes: %s and %s; the hash covers a field no signature covers", hp, hm)
	}

	// (c) a node holding the original does not record a fork when the other
	// copy arrives: it already has that version.
	s1, err := OpenStore(t.TempDir(), k.kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s1.Install(parent, nil); !ok || err != nil {
		t.Fatalf("installing the original: ok=%v err=%v", ok, err)
	}
	ok, err := s1.Install(mod, nil)
	if err != nil {
		t.Fatalf("the same roster carrying an unused member was refused: %v", err)
	}
	if ok {
		t.Error("the same roster carrying an unused member was installed a second time")
	}
	if f := s1.Fork(); f != nil {
		t.Fatalf("two copies of one membership raised a fork record: %+v", f)
	}

	// (d) the prev chain still lines up between a node given the original and
	// one given the modified copy: the successor names one hash, and both hold
	// it.
	s2 := seedStore(t, t.TempDir(), k.kr, mod)
	if ok, err := s1.Install(next, nil); !ok || err != nil {
		t.Fatalf("the successor on the node holding the original: ok=%v err=%v", ok, err)
	}
	if ok, err := s2.Install(next, nil); !ok || err != nil {
		t.Fatalf("the successor on the node holding the modified copy: ok=%v err=%v", ok, err)
	}
	r1, raw1 := s1.Current()
	r2, raw2 := s2.Current()
	if r1 == nil || r2 == nil || r1.Seq != 2 || r2.Seq != 2 {
		t.Fatalf("the two nodes are not at the same version: %v and %v", r1, r2)
	}
	if h1, h2 := mustHash(raw1), mustHash(raw2); h1 != h2 {
		t.Fatalf("the two nodes hold different identities for seq 2: %s and %s", h1, h2)
	}
	if r1.Prev != r2.Prev {
		t.Fatalf("prev disagrees between the nodes: %q and %q", r1.Prev, r2.Prev)
	}
	if r1.Prev != hp {
		t.Fatalf("prev names %q, and the parent's identity is %q", r1.Prev, hp)
	}
}
