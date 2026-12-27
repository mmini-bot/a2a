package delegationclock

import (
	"crypto/ed25519"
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
