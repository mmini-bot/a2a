package delegationpolicy

import (
	"crypto/ed25519"
	"fmt"
)

// StoreInspection is the read-only view of a policy store.
type StoreInspection struct {
	Seq          int64
	First        *Policy
	Head         *Policy
	FirstDigest  string
	GenesisEmpty bool
}

// Inspect verifies an existing policy store read-only: the checkpoint
// signature is checked with the node key, the complete chain is verified under
// the pinned policy key, and no checkpoint is published and no policy file is
// modified. A store whose policy files are ahead of the signed checkpoint is
// reported as needing recovery rather than being repaired here.
func Inspect(dir, checkpointPath string, priv ed25519.PrivateKey, policyKey ed25519.PublicKey) (*StoreInspection, error) {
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
	if cp.Seq == 0 {
		if head != nil {
			return nil, fmt.Errorf("%w: policy storage ahead of checkpoint", ErrStorageRollback)
		}
		return &StoreInspection{Seq: 0, FirstDigest: genesisDigest, GenesisEmpty: true}, nil
	}
	if head == nil || head.Seq != cp.Seq {
		return nil, fmt.Errorf("%w: policy storage ahead of checkpoint", ErrStorageRollback)
	}
	first, err := s.readPolicy(1)
	if err != nil {
		return nil, err
	}
	if first == nil {
		return nil, fmt.Errorf("%w: policy seq 1 is missing", ErrCorrupt)
	}
	firstDigest, err := first.Digest()
	if err != nil {
		return nil, err
	}
	return &StoreInspection{Seq: cp.Seq, First: first, Head: head, FirstDigest: firstDigest}, nil
}

// InspectOutstanding verifies an existing policy store read-only under the
// pinned policy key and returns its verified head even when documents are
// ahead of the signed checkpoint. It publishes nothing and modifies no file;
// callers use it to validate an outstanding document before invoking the
// recovery-capable opener.
func InspectOutstanding(dir, checkpointPath string, priv ed25519.PrivateKey, policyKey ed25519.PublicKey) (*Policy, error) {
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
	return head, nil
}

// InspectGenesis is Inspect with the genesis digest and sequence only.
func InspectGenesis(dir, checkpointPath string, priv ed25519.PrivateKey, policyKey ed25519.PublicKey) (int64, string, error) {
	insp, err := Inspect(dir, checkpointPath, priv, policyKey)
	if err != nil {
		return 0, "", err
	}
	return insp.Seq, insp.FirstDigest, nil
}
