package delegationclock

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFollowupClockInspectGenesisReadOnly(t *testing.T) {
	root := t.TempDir()
	floor := filepath.Join(root, "state", "floor")
	cp := filepath.Join(root, "protected", "head")
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	m, err := Create(floor, cp, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	seq, pending, err := InspectGenesis(floor, cp, key)
	if err != nil || seq != 0 || pending {
		t.Fatalf("genesis = %d %v %v", seq, pending, err)
	}
	cpGenesis, _ := os.ReadFile(cp)
	// Put the floor ahead of the checkpoint; inspection must refuse without
	// republishing the checkpoint.
	if err := os.WriteFile(floor, []byte(`{"v":1,"seq":1,"floor":"2026-12-20T10:00:00.000Z","pending":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := InspectGenesis(floor, cp, key); err == nil {
		t.Fatal("accepted floor ahead of checkpoint")
	}
	if now, _ := os.ReadFile(cp); string(now) != string(cpGenesis) {
		t.Fatal("InspectGenesis republished the clock checkpoint")
	}
	// A normal advanced store is reported without mutation.
	floor = filepath.Join(root, "state", "floor2")
	cp = filepath.Join(root, "protected", "head2")
	m, err = Create(floor, cp, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Observe(Sample{Wall: time.Unix(1000, 0), Monotonic: time.Second, Uncertainty: time.Second, Synchronized: true}); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	fBefore, _ := os.ReadFile(floor)
	cBefore, _ := os.ReadFile(cp)
	seq, _, err = InspectGenesis(floor, cp, key)
	if err != nil || seq != 1 {
		t.Fatalf("advanced = %d %v", seq, err)
	}
	fAfter, _ := os.ReadFile(floor)
	cAfter, _ := os.ReadFile(cp)
	if string(fBefore) != string(fAfter) || string(cBefore) != string(cAfter) {
		t.Fatal("InspectGenesis mutated advanced clock store")
	}
}

func TestFollowupClockInspectInterruptedPreviousPublication(t *testing.T) {
	root := t.TempDir()
	floor := filepath.Join(root, "state", "floor")
	cp := filepath.Join(root, "protected", "head")
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	m, err := Create(floor, cp, key)
	if err != nil {
		t.Fatal(err)
	}
	for i, wall := range []int64{1000, 1001} {
		s := Sample{Wall: time.Unix(wall, 0).UTC(), Monotonic: time.Duration(i+1) * time.Second,
			Uncertainty: time.Second, Synchronized: true}
		if _, err := m.Observe(s); err != nil {
			t.Fatalf("observe %d: %v", i, err)
		}
	}
	crash := errors.New("crash after .previous publication")
	faultAfterPreviousPublication = func() error { return crash }
	_, err = m.Observe(Sample{Wall: time.Unix(1002, 0).UTC(), Monotonic: 3 * time.Second,
		Uncertainty: time.Second, Synchronized: true})
	faultAfterPreviousPublication = nil
	if !errors.Is(err, crash) {
		t.Fatalf("observe with fault = %v, want crash", err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	floorRaw, err := os.ReadFile(floor)
	if err != nil {
		t.Fatal(err)
	}
	cpRaw, err := os.ReadFile(cp)
	if err != nil {
		t.Fatal(err)
	}
	prevRaw, err := os.ReadFile(floor + ".previous")
	if err != nil {
		t.Fatal(err)
	}
	floorSeq, _, _, err := parseFloor(floorRaw)
	if err != nil || floorSeq != 2 {
		t.Fatalf("floor seq = %d, %v; want 2", floorSeq, err)
	}
	prevSeq, _, _, err := parseFloor(prevRaw)
	if err != nil || prevSeq != 2 {
		t.Fatalf(".previous seq = %d, %v; want 2", prevSeq, err)
	}
	mv := &Monitor{priv: key}
	cpParsed, err := mv.verify(cpRaw)
	if err != nil || cpParsed.Seq != 2 || cpParsed.Digest != digest(floorRaw) {
		t.Fatalf("checkpoint = %+v, %v; want seq 2 matching floor", cpParsed, err)
	}
	if !bytes.Equal(prevRaw, floorRaw) {
		t.Fatal(".previous does not hold the interrupted current floor bytes")
	}
	insp, err := InspectRecovery(floor, cp, key)
	if err != nil || insp.Ahead || insp.HeadSeq != 2 || insp.CheckpointSeq != 2 {
		t.Fatalf("inspection after interrupted .previous publication = %+v, %v", insp, err)
	}
	if insp.PredecessorDigest != "" {
		t.Fatalf("interrupted-write .previous reported predecessor evidence %s", insp.PredecessorDigest)
	}
	if _, err := InspectRecoveryRequiringPredecessor(floor, cp, key); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("pending-record inspection = %v, want ErrCorrupt", err)
	}
	m2, err := Open(floor, cp, key)
	if err != nil {
		t.Fatalf("open after interrupted .previous publication: %v", err)
	}
	if err := m2.Close(); err != nil {
		t.Fatal(err)
	}
}
