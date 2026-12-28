package delegationpolicy

import (
	"crypto/ed25519"
	"fmt"
)

// RecoveryInspection is the read-only recovery view of a policy store. It
// reports the signed checkpoint and the verified journal head separately so
// recovery can decide whether a checkpoint republication is needed.
type RecoveryInspection struct {
	CheckpointSeq    int64
	CheckpointDigest string
	HeadSeq          int64
	HeadDigest       string
	Ahead            bool
	PrefixDigests    []string
	GenesisDigest    string
}

// InspectRecovery verifies an existing policy store read-only, including a
// verified chain whose documents are ahead of the signed checkpoint. It never
// publishes a checkpoint or modifies a document.
func InspectRecovery(dir, checkpointPath string, priv ed25519.PrivateKey, policyKey ed25519.PublicKey) (*RecoveryInspection, error) {
	s, err := newStore(dir, checkpointPath, priv, policyKey, false)
	if err != nil {
		return nil, err
	}
	cp, err := s.readCheckpoint()
	if err != nil {
		return nil, err
	}
	head, err := s.verifyChain(cp)
	if err != nil {
		return nil, err
	}
	out := &RecoveryInspection{
		CheckpointSeq: cp.Seq, CheckpointDigest: cp.Digest,
		GenesisDigest: genesisDigest, PrefixDigests: []string{},
	}
	seqs, err := s.History()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	for _, seq := range seqs {
		p, err := s.readPolicy(seq)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCorrupt, err)
		}
		if p == nil {
			return nil, fmt.Errorf("%w: missing policy at seq %d", ErrCorrupt, seq)
		}
		d, err := p.Digest()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCorrupt, err)
		}
		out.PrefixDigests = append(out.PrefixDigests, d)
	}
	if head == nil {
		out.HeadSeq = 0
		out.HeadDigest = genesisDigest
	} else {
		hd, err := head.Digest()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCorrupt, err)
		}
		out.HeadSeq = head.Seq
		out.HeadDigest = hd
	}
	if out.HeadSeq < out.CheckpointSeq {
		return nil, ErrStorageRollback
	}
	out.Ahead = out.HeadSeq > out.CheckpointSeq
	if out.Ahead && out.CheckpointSeq > 0 && out.CheckpointSeq <= int64(len(out.PrefixDigests)) {
		if out.PrefixDigests[out.CheckpointSeq-1] != out.CheckpointDigest {
			return nil, ErrCorrupt
		}
	}
	return out, nil
}

// InspectPolicyAt returns the verified installed policy at seq read-only, or
// nil when seq is not installed.
func InspectPolicyAt(dir, checkpointPath string, priv ed25519.PrivateKey, policyKey ed25519.PublicKey, seq int64) (*Policy, error) {
	s, err := newStore(dir, checkpointPath, priv, policyKey, false)
	if err != nil {
		return nil, err
	}
	cp, err := s.readCheckpoint()
	if err != nil {
		return nil, err
	}
	head, err := s.verifyChain(cp)
	if err != nil {
		return nil, err
	}
	if head == nil || seq < 1 || seq > head.Seq {
		return nil, nil
	}
	return s.readPolicy(seq)
}

// PolicyAt returns the verified policy installed at seq, or nil when absent.
func (s *Store) PolicyAt(seq int64) (*Policy, error) {
	if s == nil {
		return nil, ErrInvalid
	}
	unlock, err := lockStore(s.lockPath())
	if err != nil {
		return nil, err
	}
	defer unlock()
	cp, err := s.readCheckpoint()
	if err != nil {
		return nil, err
	}
	head, err := s.verifyChain(cp)
	if err != nil {
		return nil, err
	}
	if head == nil || seq < 1 || seq > head.Seq {
		return nil, nil
	}
	return s.readPolicy(seq)
}
