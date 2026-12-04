// Batch fourteen, item 4: coordinator key rotation on a live node.
//
// A rotation is a two-stage transition. The config pins the successor beside
// the key it replaces; a roster the successor signed is accepted while both are
// pinned, and installing it retires the old key - from that version on the old
// key signs nothing that becomes current, while it keeps verifying the history
// below the rotation, because a rotation must not turn into a re-baseline. A
// roster under the old key is accepted for 24 hours from the moment the
// successor was pinned, and refused after that; a window that cannot be
// measured is treated as past.

package roster

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

type rotationFixture struct {
	k      v2keys
	capN   Signer
	newPub ed25519.PublicKey
	now    time.Time
}

func newRotationFixture(t *testing.T) rotationFixture {
	t.Helper()
	k := newV2Keys(t)
	pub, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return rotationFixture{
		k:      k,
		capN:   Signer{KeyID: KeyCaptain, Key: sk},
		newPub: pub,
		now:    time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
	}
}

func (f rotationFixture) keyring(start time.Time) Keyring {
	kr := f.k.kr
	kr.CaptainNext = f.newPub
	kr.RotationStart = start
	kr.Now = func() time.Time { return f.now }
	return kr
}

// The sequence the operator will run: both keys pinned, a roster signed by the
// successor is accepted, the old key is refused afterwards, and the history
// below the rotation still verifies.
func TestSuccessorSignedRosterIsAcceptedAndRetiresTheOldKey(t *testing.T) {
	f := newRotationFixture(t)
	kr := f.keyring(f.now.Add(-time.Hour))

	held := signV2(t, f.k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	s := seedStore(t, t.TempDir(), kr, held)

	next := &Roster{Nodes: []Node{{ID: "a"}, {ID: "c"}}}
	raw, err := Sign(next, []Signer{f.capN, {KeyID: KeyMate, Key: f.k.mate}}, held, nil)
	if err != nil {
		t.Fatalf("signing with the successor: %v", err)
	}
	if ok, err := s.Install(raw, nil); !ok || err != nil {
		t.Fatalf("a roster signed by the pinned successor was refused: ok=%v err=%v", ok, err)
	}
	recs := s.Rotations()
	if len(recs) != 1 || recs[0].KeyID != KeyCaptain || recs[0].Seq != 2 {
		t.Fatalf("rotation records = %+v; want one for the captain at seq 2", recs)
	}

	// The old key signs nothing that becomes current any more.
	stale := &Roster{Nodes: []Node{{ID: "a"}, {ID: "d"}}}
	oldAgain, err := Sign(stale, []Signer{{KeyID: KeyCaptain, Key: f.k.cap}, {KeyID: KeyMate, Key: f.k.mate}}, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Install(oldAgain, nil); err == nil {
		t.Fatal("a roster signed by the retired key was accepted")
	} else if !strings.Contains(err.Error(), "retired") {
		t.Errorf("refusal = %v; want it to name the retired key", err)
	}

	// The history below the rotation is still authenticated by the retired key.
	versions, problems, err := s.VerifiedHistory()
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 2 {
		t.Fatalf("verified history has %d versions, want 2", len(versions))
	}
	for _, p := range problems {
		if !p.Explained {
			t.Errorf("unexplained history problem after the rotation: %+v", p)
		}
	}
}

// Inside the window the old key still signs; past it, or with no readable
// start, it does not.
func TestOldKeySignsOnlyInsideTheWindow(t *testing.T) {
	f := newRotationFixture(t)
	mk := func() []byte {
		raw, err := Sign(&Roster{Nodes: []Node{{ID: "a"}, {ID: "b"}}},
			[]Signer{{KeyID: KeyCaptain, Key: f.k.cap}, {KeyID: KeyMate, Key: f.k.mate}}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if _, err := Verify(mk(), f.keyring(f.now.Add(-time.Hour))); err != nil {
		t.Fatalf("the old key was refused inside the window: %v", err)
	}
	if _, err := Verify(mk(), f.keyring(f.now.Add(-25*time.Hour))); err == nil {
		t.Fatal("the old key was accepted past the window")
	} else if !strings.Contains(err.Error(), "rotating away from") {
		t.Errorf("refusal = %v; want it to name the rotation", err)
	}
	if _, err := Verify(mk(), f.keyring(time.Time{})); err == nil {
		t.Fatal("the old key was accepted although the window cannot be measured")
	} else if !strings.Contains(err.Error(), "cannot be measured") {
		t.Errorf("refusal = %v; want it to name the unmeasurable window", err)
	}
}

// The retirement survives a restart: the record is read before the current
// roster is verified, and the old key stays refused.
func TestRetirementSurvivesARestart(t *testing.T) {
	f := newRotationFixture(t)
	kr := f.keyring(f.now.Add(-time.Hour))
	dir := t.TempDir()
	held := signV2(t, f.k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	s := seedStore(t, dir, kr, held)
	raw, err := Sign(&Roster{Nodes: []Node{{ID: "a"}, {ID: "c"}}}, []Signer{f.capN, {KeyID: KeyMate, Key: f.k.mate}}, held, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Install(raw, nil); !ok || err != nil {
		t.Fatalf("install: ok=%v err=%v", ok, err)
	}

	reopened, err := OpenStore(dir, f.keyring(time.Time{}))
	if err != nil {
		t.Fatalf("reopening after the rotation: %v", err)
	}
	stale, err := Sign(&Roster{Nodes: []Node{{ID: "a"}, {ID: "d"}}},
		[]Signer{{KeyID: KeyCaptain, Key: f.k.cap}, {KeyID: KeyMate, Key: f.k.mate}}, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Install(stale, nil); err == nil {
		t.Fatal("after the restart the retired key signed a roster that was accepted")
	}
	if got := len(reopened.Rotations()); got != 1 {
		t.Fatalf("after the restart %d rotation records, want 1", got)
	}
}
