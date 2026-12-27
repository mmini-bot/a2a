package delegationclock

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
)

const genesisFloorJSON = `{"v":1,"seq":0,"floor":"1970-01-01T00:00:00.000Z","pending":false}`

// GenesisDigest is the digest of the clock floor's genesis record.
func GenesisDigest() string { return digest([]byte(genesisFloorJSON)) }

// InspectGenesis verifies an existing clock floor read-only and returns its
// current sequence and pending flag. It never opens a monitor, acquires a
// lock, truncates a journal, or republishes anything: a store whose floor is
// ahead of its checkpoint is reported as corrupt rather than repaired.
func InspectGenesis(floorPath, checkpointPath string, priv ed25519.PrivateKey) (uint64, bool, error) {
	if len(priv) != ed25519.PrivateKeySize || !bytes.Equal(priv, ed25519.NewKeyFromSeed(priv.Seed())) {
		return 0, false, ErrInvalid
	}
	cpRaw, err := read(checkpointPath, ErrCheckpoint)
	if err != nil {
		return 0, false, err
	}
	m := &Monitor{priv: bytes.Clone(priv)}
	cp, err := m.verify(cpRaw)
	if err != nil {
		return 0, false, err
	}
	raw, err := read(floorPath, ErrCorrupt)
	if err != nil {
		return 0, false, err
	}
	seq, _, pending, err := parseFloor(raw)
	if err != nil {
		return 0, false, err
	}
	if seq < cp.Seq {
		return 0, false, ErrStorageRollback
	}
	if seq > cp.Seq {
		return 0, false, fmt.Errorf("%w: floor ahead of checkpoint", ErrCorrupt)
	}
	if digest(raw) != cp.Digest {
		return 0, false, ErrCorrupt
	}
	if seq == 0 && digest(raw) != GenesisDigest() {
		return 0, false, ErrCorrupt
	}
	return seq, pending, nil
}
