// Roster v2: two signatures out of three keys, plus an epoch.
//
// The envelope carries roster_v 2 and a list of signatures, each naming the key
// that made it. A v2 roster is valid only with at least two valid signatures
// from distinct keys of the set (captain, mate, offline recovery); one
// signature is never enough and one key never signs twice. The routine pair
// (captain + mate) leaves the epoch alone; any set that includes the offline
// recovery key raises it by exactly one and carries recovery:true, which is
// what makes a recovery roster acceptable exactly once.

package roster

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
)

type v2keys struct {
	cap, mate, off ed25519.PrivateKey
	kr             Keyring
}

func newV2Keys(t *testing.T) v2keys {
	t.Helper()
	mk := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		pub, sk, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return pub, sk
	}
	var k v2keys
	var cpub, mpub, opub ed25519.PublicKey
	cpub, k.cap = mk()
	mpub, k.mate = mk()
	opub, k.off = mk()
	k.kr = Keyring{Captain: cpub, Mate: mpub, Recovery: opub}
	return k
}

func (k v2keys) signers(ids ...string) []Signer {
	var out []Signer
	for _, id := range ids {
		switch id {
		case KeyCaptain:
			out = append(out, Signer{KeyID: id, Key: k.cap})
		case KeyMate:
			out = append(out, Signer{KeyID: id, Key: k.mate})
		case KeyRecovery:
			out = append(out, Signer{KeyID: id, Key: k.off})
		}
	}
	return out
}

// signV2 signs a v2 roster with the named keys and the epoch/recovery the
// caller states, because the signer signs what it is given and the verifier
// (and the store) is the authority on whether that is acceptable.
func signV2(t *testing.T, k v2keys, r *Roster, ids []string, prev []byte) []byte {
	t.Helper()
	raw, err := Sign(r, k.signers(ids...), prev, nil)
	if err != nil {
		t.Fatalf("Sign(%v): %v", ids, err)
	}
	return raw
}

// rewrite re-marshals a signed roster after the test edited its signature list.
// The signatures cover the document without the signatures, so dropping or
// duplicating an entry leaves the others valid: exactly the shapes a verifier
// must refuse on its own rules.
func rewrite(t *testing.T, raw []byte) []byte {
	t.Helper()
	r, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func baseRoster(id string) *Roster {
	return &Roster{Nodes: []Node{{ID: "a"}, {ID: id}}}
}

// One signature is never enough, even the Captain's.
func TestV2RefusesASingleSignatureEvenFromTheCaptain(t *testing.T) {
	k := newV2Keys(t)
	raw := signV2(t, k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	r, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	r.Sigs = r.Sigs[:1] // keep the captain's
	for _, s := range r.Sigs {
		if s.KeyID != KeyCaptain {
			t.Fatalf("the surviving signature is %q, want the captain's", s.KeyID)
		}
	}
	raw = rewrite(t, mustMarshal(t, r))
	if _, err := Verify(raw, k.kr); err == nil {
		t.Fatal("a v2 roster signed by the captain alone was accepted")
	} else if !strings.Contains(err.Error(), "at least two signatures") {
		t.Errorf("refusal = %v; want it to name the two-signature rule", err)
	}
}

// Two signatures from one key are one signature, not two.
func TestV2RefusesTwoSignaturesFromTheSameKey(t *testing.T) {
	k := newV2Keys(t)
	raw := signV2(t, k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	r, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	var capSig Sig
	for _, s := range r.Sigs {
		if s.KeyID == KeyCaptain {
			capSig = s
		}
	}
	r.Sigs = []Sig{capSig, capSig}
	raw = rewrite(t, mustMarshal(t, r))
	if _, err := Verify(raw, k.kr); err == nil {
		t.Fatal("a v2 roster carrying two signatures from the captain key was accepted")
	} else if !strings.Contains(err.Error(), "same key") {
		t.Errorf("refusal = %v; want it to name the duplicate key", err)
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The routine pair changes nothing about the epoch, and the roster records
// which two keys signed it.
func TestV2RoutinePairIsAcceptedAndKeepsTheEpoch(t *testing.T) {
	k := newV2Keys(t)
	v1 := signV1(t, k, baseRoster("b"), nil)
	s := seedStore(t, t.TempDir(), k.kr, v1)
	raw := signV2(t, k, baseRoster("c"), []string{KeyCaptain, KeyMate}, v1)
	ok, err := s.Install(raw, nil)
	if err != nil || !ok {
		t.Fatalf("the routine pair was refused: ok=%v err=%v", ok, err)
	}
	cur, _ := s.Current()
	if cur.Epoch != 0 {
		t.Errorf("routine roster epoch = %d, want 0 (unchanged)", cur.Epoch)
	}
	if cur.Recovery {
		t.Error("a routine roster claims recovery")
	}
	if strings.Join(cur.Signers, ",") != KeyCaptain+","+KeyMate {
		t.Errorf("recorded signers = %v, want [%s %s]", cur.Signers, KeyCaptain, KeyMate)
	}
	// And the next routine roster, same epoch, is accepted too.
	next := signV2(t, k, baseRoster("d"), []string{KeyCaptain, KeyMate}, raw)
	if ok, err := s.Install(next, nil); !ok || err != nil {
		t.Fatalf("second routine roster refused: ok=%v err=%v", ok, err)
	}
	// It may not raise the epoch either: that is the recovery key's power.
	bumped := &Roster{Nodes: baseRoster("e").Nodes, Epoch: 1}
	if _, err := s.Install(signV2(t, k, bumped, []string{KeyCaptain, KeyMate}, next), nil); err == nil {
		t.Fatal("a roster signed by the routine pair raised the epoch")
	} else if !strings.Contains(err.Error(), "only the offline recovery key may raise") {
		t.Errorf("refusal = %v; want it to name the recovery key", err)
	}
}

func signV1(t *testing.T, k v2keys, r *Roster, prev []byte) []byte {
	t.Helper()
	raw, err := SignV1(r, k.cap, prev, nil)
	if err != nil {
		t.Fatalf("SignV1: %v", err)
	}
	return raw
}

// A recovery roster is the Mate with the offline key: epoch plus exactly one,
// recovery:true, and never a second time with the same epoch.
func TestV2RecoveryNeedsEpochPlusOne(t *testing.T) {
	k := newV2Keys(t)
	v1 := signV1(t, k, baseRoster("b"), nil)
	s := seedStore(t, t.TempDir(), k.kr, v1)
	// No bump: refused, and the reason names the epoch.
	noBump := &Roster{Nodes: baseRoster("c").Nodes, Epoch: 0, Recovery: true}
	raw := signV2(t, k, noBump, []string{KeyMate, KeyRecovery}, v1)
	if _, err := s.Install(raw, nil); err == nil {
		t.Fatal("a recovery roster that did not raise the epoch was accepted")
	} else if !strings.Contains(err.Error(), "epoch") {
		t.Errorf("refusal = %v; want it to name the epoch rule", err)
	}
	// Two steps at once: refused.
	two := &Roster{Nodes: baseRoster("c").Nodes, Epoch: 2, Recovery: true}
	if _, err := s.Install(signV2(t, k, two, []string{KeyMate, KeyRecovery}, v1), nil); err == nil {
		t.Fatal("a recovery roster that raised the epoch by two was accepted")
	}
	// The flag is part of the rule: an epoch bump without recovery:true is
	// refused, and so is the flag without the offline key.
	flagged := &Roster{Nodes: baseRoster("c").Nodes, Epoch: 1, Recovery: false}
	if _, err := Verify(signV2(t, k, flagged, []string{KeyMate, KeyRecovery}, v1), k.kr); err == nil {
		t.Fatal("a roster the offline key signed without recovery:true was accepted")
	}
	claim := &Roster{Nodes: baseRoster("c").Nodes, Epoch: 1, Recovery: true}
	if _, err := Verify(signV2(t, k, claim, []string{KeyCaptain, KeyMate}, v1), k.kr); err == nil {
		t.Fatal("a routine roster claiming recovery:true was accepted")
	}
	// The real thing.
	good := &Roster{Nodes: baseRoster("c").Nodes, Epoch: 1, Recovery: true}
	raw = signV2(t, k, good, []string{KeyMate, KeyRecovery}, v1)
	ok, err := s.Install(raw, nil)
	if err != nil || !ok {
		t.Fatalf("the recovery roster was refused: ok=%v err=%v", ok, err)
	}
	cur, _ := s.Current()
	if cur.Epoch != 1 || !cur.Recovery {
		t.Fatalf("installed recovery roster: epoch=%d recovery=%v, want 1 true", cur.Epoch, cur.Recovery)
	}
	if strings.Join(cur.Signers, ",") != KeyMate+","+KeyRecovery {
		t.Errorf("recorded signers = %v, want [%s %s]", cur.Signers, KeyMate, KeyRecovery)
	}
}

// A recovery roster is accepted once: a later roster with the same epoch - the
// replay of a recovery that already happened - is refused because its epoch is
// not greater than the one the node holds.
func TestV2ReplayOfAnAcceptedRecoveryRosterIsRefused(t *testing.T) {
	k := newV2Keys(t)
	v1 := signV1(t, k, baseRoster("b"), nil)
	s := seedStore(t, t.TempDir(), k.kr, v1)
	rec := &Roster{Nodes: baseRoster("c").Nodes, Epoch: 1, Recovery: true}
	raw := signV2(t, k, rec, []string{KeyMate, KeyRecovery}, v1)
	if ok, err := s.Install(raw, nil); !ok || err != nil {
		t.Fatalf("the first recovery roster: ok=%v err=%v", ok, err)
	}
	// The same recovery, replayed as a new version: same epoch, so refused.
	replay := &Roster{Nodes: baseRoster("d").Nodes, Epoch: 1, Recovery: true}
	if _, err := s.Install(signV2(t, k, replay, []string{KeyMate, KeyRecovery}, raw), nil); err == nil {
		t.Fatal("a replayed recovery roster was accepted")
	} else if !strings.Contains(err.Error(), "not greater") {
		t.Errorf("refusal = %v; want it to say the epoch is not greater", err)
	}
	cur, _ := s.Current()
	if cur.Seq != 2 || cur.Epoch != 1 {
		t.Errorf("the refused replay moved the store: seq=%d epoch=%d", cur.Seq, cur.Epoch)
	}
}

// The emergency path: the Captain with the offline key when the Mate is lost.
// Same epoch rule, so it is accepted once as well.
func TestV2EmergencyCaptainAndOfflineFollowsTheEpochRule(t *testing.T) {
	k := newV2Keys(t)
	v1 := signV1(t, k, baseRoster("b"), nil)
	s := seedStore(t, t.TempDir(), k.kr, v1)
	flat := &Roster{Nodes: baseRoster("c").Nodes, Epoch: 0, Recovery: true}
	if _, err := s.Install(signV2(t, k, flat, []string{KeyCaptain, KeyRecovery}, v1), nil); err == nil {
		t.Fatal("the emergency pair without the epoch bump was accepted")
	}
	bumped := &Roster{Nodes: baseRoster("c").Nodes, Epoch: 1, Recovery: true}
	if ok, err := s.Install(signV2(t, k, bumped, []string{KeyCaptain, KeyRecovery}, v1), nil); err != nil || !ok {
		t.Fatalf("the emergency pair with the epoch bump was refused: ok=%v err=%v", ok, err)
	}
	cur, _ := s.Current()
	if cur.Epoch != 1 || strings.Join(cur.Signers, ",") != KeyCaptain+","+KeyRecovery {
		t.Fatalf("installed: epoch=%d signers=%v", cur.Epoch, cur.Signers)
	}
}

// All three keys is a superset of a pair: it is accepted, and because the
// offline key is in it, it is a recovery roster and must carry the bump.
func TestV2ThreeKeysIsRecovery(t *testing.T) {
	k := newV2Keys(t)
	v1 := signV1(t, k, baseRoster("b"), nil)
	s := seedStore(t, t.TempDir(), k.kr, v1)
	flat := &Roster{Nodes: baseRoster("c").Nodes, Epoch: 0, Recovery: true}
	if _, err := s.Install(signV2(t, k, flat, []string{KeyCaptain, KeyMate, KeyRecovery}, v1), nil); err == nil {
		t.Fatal("a three-key roster without the epoch bump was accepted")
	}
	bumped := &Roster{Nodes: baseRoster("c").Nodes, Epoch: 1, Recovery: true}
	if ok, err := s.Install(signV2(t, k, bumped, []string{KeyCaptain, KeyMate, KeyRecovery}, v1), nil); err != nil || !ok {
		t.Fatalf("a three-key recovery roster was refused: ok=%v err=%v", ok, err)
	}
}

// A signature naming a key this node does not pin is refused, not skipped.
func TestV2RefusesAKeyThisNodeDoesNotPin(t *testing.T) {
	k := newV2Keys(t)
	partial := Keyring{Captain: k.kr.Captain, Mate: k.kr.Mate} // no recovery key
	raw := signV2(t, k, &Roster{Nodes: baseRoster("b").Nodes, Epoch: 1, Recovery: true}, []string{KeyMate, KeyRecovery}, nil)
	if _, err := Verify(raw, partial); err == nil {
		t.Fatal("a signature by an unpinned key was accepted")
	} else if !strings.Contains(err.Error(), "does not pin") {
		t.Errorf("refusal = %v; want it to name the unpinned key", err)
	}
}

// The v1 exception: a v1 roster is still accepted while this node's roster is
// v1, and refused once this node holds a v2 roster.
func TestV1IsAcceptedOnlyUntilTheNodeHoldsV2(t *testing.T) {
	k := newV2Keys(t)
	v1 := signV1(t, k, baseRoster("b"), nil)
	s := seedStore(t, t.TempDir(), k.kr, v1)
	v1b := signV1(t, k, baseRoster("c"), v1)
	if ok, err := s.Install(v1b, nil); !ok || err != nil {
		t.Fatalf("a second v1 roster while the fleet is v1: ok=%v err=%v", ok, err)
	}
	v2 := signV2(t, k, baseRoster("d"), []string{KeyCaptain, KeyMate}, v1b)
	if ok, err := s.Install(v2, nil); !ok || err != nil {
		t.Fatalf("the v2 roster that ends the transition: ok=%v err=%v", ok, err)
	}
	v1c := signV1(t, k, baseRoster("e"), v2)
	if _, err := s.Install(v1c, nil); err == nil {
		t.Fatal("a v1 roster was accepted after this node held a v2 roster")
	} else if !strings.Contains(err.Error(), "v1 exception is over") {
		t.Errorf("refusal = %v; want it to name the end of the v1 exception", err)
	}
}

// The epoch this node holds is what the next roster is measured against: a
// carried chain cannot walk it backwards or skip a bump.
func TestV2EpochIsCheckedAlongTheWholeChain(t *testing.T) {
	k := newV2Keys(t)
	s, err := OpenStore(t.TempDir(), k.kr)
	if err != nil {
		t.Fatal(err)
	}
	base := signV2(t, k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	if ok, err := s.Install(base, nil); !ok || err != nil {
		t.Fatalf("base: ok=%v err=%v", ok, err)
	}
	// seq 2 is a recovery roster (epoch 1), seq 3 is routine (epoch 1): a
	// node that receives only seq 3 must fetch seq 2 and end at epoch 1.
	seq2 := signV2(t, k, &Roster{Nodes: baseRoster("c").Nodes, Epoch: 1, Recovery: true}, []string{KeyMate, KeyRecovery}, base)
	seq3 := signV2(t, k, &Roster{Nodes: baseRoster("d").Nodes, Epoch: 1}, []string{KeyCaptain, KeyMate}, seq2)
	versions := map[uint64][]byte{2: seq2}
	ok, err := s.Install(seq3, func(seq uint64) ([]byte, error) {
		if b, has := versions[seq]; has {
			return b, nil
		}
		return nil, errNotFetched
	})
	if err != nil || !ok {
		t.Fatalf("chain base->recovery->routine refused: ok=%v err=%v", ok, err)
	}
	cur, _ := s.Current()
	if cur.Seq != 3 || cur.Epoch != 1 {
		t.Fatalf("current: seq=%d epoch=%d, want 3 and 1", cur.Seq, cur.Epoch)
	}
	// A carried segment whose recovery version jumps the epoch is refused as
	// a whole, and nothing is installed.
	s2, err := OpenStore(t.TempDir(), k.kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s2.Install(base, nil); !ok || err != nil {
		t.Fatal(err)
	}
	jump := signV2(t, k, &Roster{Nodes: baseRoster("z").Nodes, Epoch: 2, Recovery: true}, []string{KeyMate, KeyRecovery}, base)
	if _, err := s2.InstallSegment([][]byte{jump}); err == nil {
		t.Fatal("a carried recovery version that raised the epoch by two was accepted")
	}
	if s2.Seq() != 1 {
		t.Fatalf("a refused segment installed something (seq=%d)", s2.Seq())
	}
}

type notFetchedErr struct{}

func (notFetchedErr) Error() string { return "not fetched by this test" }

var errNotFetched = notFetchedErr{}
