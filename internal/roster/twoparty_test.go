// Batch fourteen, item 3: signing a v2 roster is a two-step operation that
// never moves a private key. Each machine signs one share over the prepared
// document; the shares are combined, verified, and ordered by key id, so the
// same set in any order produces the same bytes - the bytes a single-machine
// sign would have produced. A partial signature is not a roster and can never
// become current.

package roster

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// stripSignatures returns the document a signer signs: the roster with its
// signature members empty.
func stripSignatures(t *testing.T, raw []byte) []byte {
	t.Helper()
	r, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	r.Sig = ""
	r.Sigs = nil
	out, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The combined output is byte for byte what a single machine signing both keys
// would have produced, whatever order the signature files arrive in.
func TestTwoPartyCeremonyReproducesTheSingleMachineRoster(t *testing.T) {
	k := newV2Keys(t)
	single := signV2(t, k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	doc := stripSignatures(t, single)

	capSig, err := SignPartial(doc, Signer{KeyID: KeyCaptain, Key: k.cap})
	if err != nil {
		t.Fatalf("partial captain: %v", err)
	}
	mateSig, err := SignPartial(doc, Signer{KeyID: KeyMate, Key: k.mate})
	if err != nil {
		t.Fatalf("partial mate: %v", err)
	}

	for _, order := range [][][]byte{{capSig, mateSig}, {mateSig, capSig}} {
		combined, err := CombineSignatures(doc, order, k.kr)
		if err != nil {
			t.Fatalf("combine: %v", err)
		}
		if !bytes.Equal(combined, single) {
			t.Fatalf("the combined roster differs from the single-machine roster:\n%s\n---\n%s", combined, single)
		}
	}
}

// A node accepts the combined roster through the ordinary install path.
func TestANodeAcceptsACombinedRoster(t *testing.T) {
	k := newV2Keys(t)
	first := signV2(t, k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	s := seedStore(t, t.TempDir(), k.kr, first)

	doc, err := Prepare(baseRoster("c"), first)
	if err != nil {
		t.Fatal(err)
	}
	capSig, err := SignPartial(doc, Signer{KeyID: KeyCaptain, Key: k.cap})
	if err != nil {
		t.Fatal(err)
	}
	mateSig, err := SignPartial(doc, Signer{KeyID: KeyMate, Key: k.mate})
	if err != nil {
		t.Fatal(err)
	}
	combined, err := CombineSignatures(doc, [][]byte{capSig, mateSig}, k.kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Install(combined, nil); !ok || err != nil {
		t.Fatalf("the node refused the combined roster: ok=%v err=%v", ok, err)
	}
	if s.Seq() != 2 {
		t.Fatalf("the node is at seq %d, want 2", s.Seq())
	}
}

// A partial signature is not a roster: no verifier reads it and no store
// installs it.
func TestAPartialSignatureIsNotARoster(t *testing.T) {
	k := newV2Keys(t)
	doc, err := Prepare(baseRoster("b"), nil)
	if err != nil {
		t.Fatal(err)
	}
	part, err := SignPartial(doc, Signer{KeyID: KeyCaptain, Key: k.cap})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(part, k.kr); err == nil {
		t.Fatal("a partial signature verified as a roster")
	}
	if _, err := Parse(part); err == nil {
		t.Fatal("a partial signature parsed as a roster")
	}
	s := seedStore(t, t.TempDir(), k.kr, signV2(t, k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil))
	if _, err := s.Install(part, nil); err == nil {
		t.Fatal("a store installed a partial signature")
	}
}

// Signatures over different documents, a duplicate signer and a set of one are
// refused by the combiner, not discovered later on every node.
func TestCombineRefusesWhatItCannotProve(t *testing.T) {
	k := newV2Keys(t)
	doc, err := Prepare(baseRoster("b"), nil)
	if err != nil {
		t.Fatal(err)
	}
	otherDoc, err := Prepare(baseRoster("z"), nil)
	if err != nil {
		t.Fatal(err)
	}
	capSig, err := SignPartial(doc, Signer{KeyID: KeyCaptain, Key: k.cap})
	if err != nil {
		t.Fatal(err)
	}
	mateSig, err := SignPartial(doc, Signer{KeyID: KeyMate, Key: k.mate})
	if err != nil {
		t.Fatal(err)
	}
	otherSig, err := SignPartial(otherDoc, Signer{KeyID: KeyMate, Key: k.mate})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := CombineSignatures(doc, [][]byte{capSig, otherSig}, k.kr); err == nil {
		t.Fatal("signatures over two different documents were combined")
	} else if !strings.Contains(err.Error(), "different documents") {
		t.Errorf("refusal = %v; want it to name the documents", err)
	}
	if _, err := CombineSignatures(doc, [][]byte{capSig, capSig}, k.kr); err == nil {
		t.Fatal("the same signer was accepted twice")
	} else if !strings.Contains(err.Error(), "once by each key") {
		t.Errorf("refusal = %v; want it to name the duplicate", err)
	}
	if _, err := CombineSignatures(doc, [][]byte{capSig}, k.kr); err == nil {
		t.Fatal("a combined roster was produced from one signature")
	} else if !strings.Contains(err.Error(), "at least two signatures") {
		t.Errorf("refusal = %v; want it to name the two-signature rule", err)
	}

	// A signature made by a key that is not the pinned one for its id.
	impostor := newV2Keys(t)
	bad, err := SignPartial(doc, Signer{KeyID: KeyMate, Key: impostor.mate})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CombineSignatures(doc, [][]byte{capSig, bad}, k.kr); err == nil {
		t.Fatal("a signature that does not verify under the pinned mate key was combined")
	} else if !strings.Contains(err.Error(), "does not verify") {
		t.Errorf("refusal = %v; want it to name the verification", err)
	}

	// The same two signatures the refusals were built around do combine.
	if _, err := CombineSignatures(doc, [][]byte{capSig, mateSig}, k.kr); err != nil {
		t.Fatalf("the valid pair was refused: %v", err)
	}
}

// A document that was never prepared cannot be signed by parts: the signers
// would not be signing the same bytes.
func TestPartialRefusesAnUnpreparedDocument(t *testing.T) {
	k := newV2Keys(t)
	raw, err := json.Marshal(&Roster{Nodes: []Node{{ID: "a"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignPartial(raw, Signer{KeyID: KeyCaptain, Key: k.cap}); err == nil {
		t.Fatal("an unprepared document was partially signed")
	}

	prepared, err := Prepare(baseRoster("b"), nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Parse(prepared)
	if err != nil {
		t.Fatal(err)
	}
	r.IssuedAt = ""
	noTime, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignPartial(noTime, Signer{KeyID: KeyCaptain, Key: k.cap}); err == nil {
		t.Fatal("a document with no issued_at was partially signed")
	} else if !strings.Contains(err.Error(), "prepare") {
		t.Errorf("refusal = %v; want it to say to prepare the document", err)
	}
}

// A prepared document that carries a failover note keeps it through the
// combination: --failover is a direct signing step, so the ceremony is how a
// failover roster gets signed with keys on two machines, and the note is part
// of what everyone signed. A note naming a party this combination does not
// contain is refused rather than attested to.
func TestCombineKeepsTheFailoverNote(t *testing.T) {
	k := newV2Keys(t)
	note := &Failover{SignedOn: "a", CaptainLastSeen: "2026-12-04T10:11:12Z", Reason: "captain gone"}
	doc, err := Prepare(&Roster{Nodes: []Node{{ID: "a"}, {ID: "b"}}, Failover: note}, nil)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	prepared, err := Parse(doc)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.Failover == nil || prepared.Failover.SignedOn != "a" {
		t.Fatalf("the prepared document lost the note: %+v", prepared.Failover)
	}
	capSig, err := SignPartial(doc, Signer{KeyID: KeyCaptain, Key: k.cap})
	if err != nil {
		t.Fatalf("partial captain: %v", err)
	}
	mateSig, err := SignPartial(doc, Signer{KeyID: KeyMate, Key: k.mate})
	if err != nil {
		t.Fatalf("partial mate: %v", err)
	}
	combined, err := CombineSignatures(doc, [][]byte{capSig, mateSig}, k.kr)
	if err != nil {
		t.Fatalf("combine: %v", err)
	}
	r, err := Parse(combined)
	if err != nil {
		t.Fatal(err)
	}
	if r.Failover == nil || *r.Failover != *note {
		t.Fatalf("the combined roster's note = %+v, want %+v", r.Failover, note)
	}

	// A note naming a node this document does not contain, and no signature
	// does either: nothing in the combination supports the claim.
	stranger := &Failover{SignedOn: "zz", CaptainLastSeen: "2026-12-04T10:11:12Z", Reason: "captain gone"}
	badDoc, err := Prepare(&Roster{Nodes: []Node{{ID: "a"}, {ID: "b"}}, Failover: stranger}, nil)
	if err != nil {
		t.Fatalf("prepare the stranger's document: %v", err)
	}
	capSig, err = SignPartial(badDoc, Signer{KeyID: KeyCaptain, Key: k.cap})
	if err != nil {
		t.Fatal(err)
	}
	mateSig, err = SignPartial(badDoc, Signer{KeyID: KeyMate, Key: k.mate})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CombineSignatures(badDoc, [][]byte{capSig, mateSig}, k.kr); err == nil {
		t.Fatal("combine attested to a failover note naming a stranger")
	} else if !strings.Contains(err.Error(), `"zz"`) {
		t.Errorf("the refusal does not name the stranger: %v", err)
	}
}
