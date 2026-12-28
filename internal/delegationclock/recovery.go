package delegationclock

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
)

// RecoveryInspection is the read-only recovery view of the clock floor.
type RecoveryInspection struct {
	CheckpointSeq    uint64
	CheckpointDigest string
	HeadSeq          uint64
	HeadDigest       string
	Ahead            bool
	// PredecessorSeq/PredecessorDigest identify the authenticated record
	// immediately before the head (genesis for seq 1, otherwise the durable
	// .previous floor bytes whose digest is authenticated through the signed
	// checkpoint or a signed pending recovery locator, not independently
	// signed). An interrupted write after .previous publication can leave
	// .previous equal to the current floor; that state is accepted when no
	// predecessor evidence is required and reports no predecessor.
	// PrefixDigests is kept for compatibility and is never populated with
	// sequence-sized data.
	PrefixDigests     []string
	GenesisDigest     string
	PredecessorSeq    uint64
	PredecessorDigest string
}

// InspectRecovery verifies the clock floor and checkpoint read-only. A floor
// exactly one sequence ahead with authenticated .previous evidence is reported
// as Ahead so recovery can precede the monitor opener with a storage_recovery
// record. Because the writer publishes .previous before the new floor, a crash
// can leave checkpoint and floor equal with .previous holding an authenticated
// copy of the current floor; that interrupted write is accepted here when no
// predecessor evidence is required.
func InspectRecovery(floorPath, checkpointPath string, priv ed25519.PrivateKey) (*RecoveryInspection, error) {
	return inspectRecovery(floorPath, checkpointPath, priv, false)
}

// InspectRecoveryRequiringPredecessor is InspectRecovery for validating a
// pending storage_recovery record. It still requires matching predecessor
// evidence and refuses an interrupted-write .previous that only authenticates
// the current floor.
func InspectRecoveryRequiringPredecessor(floorPath, checkpointPath string, priv ed25519.PrivateKey) (*RecoveryInspection, error) {
	return inspectRecovery(floorPath, checkpointPath, priv, true)
}

func inspectRecovery(floorPath, checkpointPath string, priv ed25519.PrivateKey, requirePredecessor bool) (*RecoveryInspection, error) {
	if len(priv) != ed25519.PrivateKeySize || !bytes.Equal(priv, ed25519.NewKeyFromSeed(priv.Seed())) {
		return nil, ErrInvalid
	}
	cpRaw, err := read(checkpointPath, ErrCheckpoint)
	if err != nil {
		return nil, err
	}
	m := &Monitor{priv: priv}
	cp, err := m.verify(cpRaw)
	if err != nil {
		return nil, err
	}
	raw, err := read(floorPath, ErrCorrupt)
	if err != nil {
		return nil, err
	}
	seq, floor, pending, err := parseFloor(raw)
	if err != nil {
		return nil, err
	}
	if seq < cp.Seq {
		return nil, ErrStorageRollback
	}
	if seq > cp.Seq && seq != cp.Seq+1 {
		// Validate the sequence relation before any work or allocation sized by
		// the untrusted floor sequence.
		return nil, fmt.Errorf("%w: floor ahead of checkpoint", ErrCorrupt)
	}
	out := &RecoveryInspection{
		CheckpointSeq: cp.Seq, CheckpointDigest: cp.Digest,
		HeadSeq: seq, HeadDigest: digest(raw), Ahead: seq > cp.Seq,
		GenesisDigest: GenesisDigest(),
	}
	if seq == cp.Seq {
		if digest(raw) != cp.Digest {
			return nil, ErrCorrupt
		}
		if seq == 0 && digest(raw) != GenesisDigest() {
			return nil, ErrCorrupt
		}
		if seq == 0 {
			return out, nil
		}
		var prev []byte
		if seq == 1 {
			prev = []byte(genesisFloorJSON)
		} else {
			prev, err = read(floorPath+".previous", ErrCorrupt)
			if err != nil {
				return nil, err
			}
		}
		prevSeq, old, oldPending, err := parseFloor(prev)
		if err != nil {
			return nil, ErrCorrupt
		}
		if prevSeq == seq && digest(prev) == cp.Digest {
			// The writer published .previous (the current floor bytes, whose
			// digest the signed checkpoint authenticates) before publishing the
			// new floor and crashed. No predecessor evidence is available.
			if requirePredecessor {
				return nil, ErrCorrupt
			}
			return out, nil
		}
		if prevSeq != seq-1 || floor.Before(old) || (floor.Equal(old) && oldPending == pending) {
			return nil, ErrCorrupt
		}
		out.PredecessorSeq = prevSeq
		out.PredecessorDigest = digest(prev)
		return out, nil
	}
	var prev []byte
	if cp.Seq == 0 {
		prev = []byte(genesisFloorJSON)
	} else {
		prev, err = read(floorPath+".previous", ErrCorrupt)
		if err != nil {
			return nil, err
		}
	}
	prevSeq, old, oldPending, err := parseFloor(prev)
	if err != nil || prevSeq != cp.Seq || digest(prev) != cp.Digest || floor.Before(old) || (floor.Equal(old) && oldPending == pending) {
		return nil, ErrCorrupt
	}
	out.PredecessorSeq = prevSeq
	out.PredecessorDigest = digest(prev)
	return out, nil
}
