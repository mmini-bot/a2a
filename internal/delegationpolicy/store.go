package delegationpolicy

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

// Store errors. Every one wraps ErrInvalid.
var (
	ErrConflict = fmt.Errorf("%w: conflicting policy digest at the same sequence", ErrInvalid)
	ErrRollback = fmt.Errorf("%w: policy is superseded", ErrInvalid)
	ErrGap      = fmt.Errorf("%w: policy sequence is not contiguous", ErrInvalid)
	ErrForked   = fmt.Errorf("%w: a policy fork is unresolved", ErrInvalid)
)

const forkFileName = "fork.json"

// Store is the receiver's durable delegation policy chain: one accepted policy
// per sequence number, the highest accepted sequence and digest being the head.
// The directory is trusted local storage (host trust boundary); the policy
// files themselves carry the signature and are verified on every read.
//
// Install verifies the signature against the pinned policy signing key, checks
// the chain (section 2.6): the first policy is seq 1, a successor must pass
// CheckSuccessor against the head, a superseded sequence is refused, a gap is
// refused, and a different digest at an installed sequence is a fork: it is
// refused and a fork marker is written, after which Install refuses everything
// until an operator resolves the fork.
//
// History refuses any unexpected entry in the directory (other than fork.json
// and dot-files) so a policy file cannot hide under a wrong name.
type Store struct {
	dir, checkpointPath string
	nodeID              string
	checkpointParent    os.FileInfo
	priv                ed25519.PrivateKey
	policyKey           ed25519.PublicKey
	mu                  sync.Mutex // Protect the handle's recovery state across Install calls.
	accepted            unsignedCheckpoint
	pending             unsignedCheckpoint
	unsettled           bool
}

// Install verifies raw against the pinned policy signing key and installs it
// when it continues the chain. Installing the policy that is already the head
// again is a success and returns the installed policy.
//
// The whole check-then-write runs under an exclusive lock on the store
// directory, so a fork conflict and a successor cannot interleave: either the
// successor is installed before the fork is recorded, or it is refused with
// ErrForked.
func (s *Store) Install(raw []byte, policyKey ed25519.PublicKey) (*Policy, error) {
	if !bytes.Equal(policyKey, s.policyKey) {
		return nil, ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := lockStore(s.lockPath())
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.checkCheckpointLocation(false); err != nil {
		return nil, err
	}
	cp, err := s.readCheckpoint()
	if err != nil {
		return nil, err
	}
	if cp.Seq < s.accepted.Seq {
		return nil, ErrStorageRollback
	}
	if cp != s.accepted {
		return nil, ErrCheckpoint
	}
	head, err := s.verifyChain(cp)
	if err != nil {
		return nil, err
	}
	p, err := Verify(raw, policyKey)
	if err != nil {
		return nil, err
	}
	if head != nil && head.Seq > cp.Seq {
		// Only the same verified document may complete an interrupted install.
		d, err := p.Digest()
		if err != nil {
			return nil, err
		}
		if p.Seq != head.Seq || s.pending.Seq != p.Seq || s.pending.Digest != d {
			return nil, ErrCheckpoint
		}
		hd, err := head.Digest()
		if err != nil || hd != d {
			return nil, ErrCorrupt
		}
	}
	if s.unsettled {
		// A previous rename succeeded but its directory sync failed.
		if err := s.syncCheckpointDir(); err != nil {
			return nil, err
		}
		s.unsettled = false
	}
	installed, err := s.install(p, raw, head)
	if err != nil {
		return nil, err
	}
	if installed.Seq > cp.Seq {
		if err := s.advance(installed); err != nil {
			return nil, err
		}
	}
	return installed, nil
}

func (s *Store) install(p *Policy, raw []byte, head *Policy) (*Policy, error) {
	forked, err := s.Forked()
	if err != nil {
		return nil, err
	}
	if forked {
		return nil, ErrForked
	}
	if head == nil {
		if p.Seq != 1 {
			return nil, fmt.Errorf("%w: the first installed policy must have seq 1", ErrGap)
		}
		return s.claimPending(p, raw)
	}
	headDigest, err := head.Digest()
	if err != nil {
		return nil, err
	}
	digest, err := p.Digest()
	if err != nil {
		return nil, err
	}
	switch {
	case p.Seq < head.Seq:
		stored, err := s.readPolicy(p.Seq)
		if err != nil {
			return nil, err
		}
		if stored == nil {
			return nil, fmt.Errorf("%w: seq %d is missing from the chain", ErrInvalid, p.Seq)
		}
		storedDigest, err := stored.Digest()
		if err != nil {
			return nil, err
		}
		if storedDigest != digest {
			return nil, s.markFork(p.Seq, storedDigest, digest)
		}
		return nil, fmt.Errorf("%w: seq %d is superseded by seq %d", ErrRollback, p.Seq, head.Seq)
	case p.Seq > head.Seq+1:
		return nil, fmt.Errorf("%w: seq %d is ahead of installed seq %d", ErrGap, p.Seq, head.Seq)
	case p.Seq == head.Seq:
		if digest == headDigest {
			return head, nil
		}
		return nil, s.markFork(p.Seq, headDigest, digest)
	}
	if err := CheckSuccessor(head, p); err != nil {
		return nil, err
	}
	return s.claimPending(p, raw)
}

// Close releases any handle resources. The policy store opens files per
// operation, so Close is a no-op provided for symmetry with the other stores.
func (s *Store) Close() error { return nil }

// VerifiedHead returns the checkpointed policy head after verifying the
// complete signed chain under the store lock. It refuses rollback and an
// uncommitted successor, so callers can take an authenticated snapshot at a
// single point in time.
func (s *Store) VerifiedHead() (*Policy, error) {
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
	if cp.Seq == 0 {
		if head != nil {
			return nil, ErrStorageRollback
		}
		return nil, nil
	}
	if head == nil || head.Seq != cp.Seq {
		return nil, ErrStorageRollback
	}
	return head, nil
}

// Head returns the highest accepted policy, or nil when none is installed.
func (s *Store) Head() (*Policy, error) {
	seqs, err := s.History()
	if err != nil {
		return nil, err
	}
	if len(seqs) == 0 {
		return nil, nil
	}
	return s.readPolicy(seqs[len(seqs)-1])
}

// History returns the installed sequence numbers in ascending order. The
// sequence is checked to be contiguous from 1.
func (s *Store) History() ([]int64, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var seqs []int64
	for _, e := range entries {
		name := e.Name()
		if name == forkFileName || strings.HasPrefix(name, ".") {
			continue
		}
		digits, ok := strings.CutSuffix(name, ".json")
		seq, perr := strconv.ParseInt(digits, 10, 64)
		if !ok || len(digits) != 20 || perr != nil || seq <= 0 || fmt.Sprintf("%020d.json", seq) != name {
			return nil, fmt.Errorf("%w: unexpected file %q in the policy store", ErrInvalid, name)
		}
		seqs = append(seqs, seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	for i, seq := range seqs {
		if seq != int64(i)+1 {
			return nil, fmt.Errorf("%w: the policy store is not contiguous at seq %d", ErrInvalid, seq)
		}
	}
	return seqs, nil
}

// Forked reports whether a conflicting policy was seen at an installed
// sequence and the fork has not been resolved.
func (s *Store) Forked() (bool, error) {
	_, err := os.Lstat(s.forkPath())
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

// ResolveFork removes the fork marker. It is an operator decision made after
// inspecting the conflicting documents; the installed chain is left as it was.
func (s *Store) ResolveFork() error {
	unlock, err := lockStore(s.lockPath())
	if err != nil {
		return err
	}
	defer unlock()
	if err := os.Remove(s.forkPath()); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Claim can fail after linking the file. Remember the intended head so
// this handle can recognize a retry without accepting a foreign suffix.
func (s *Store) claimPending(p *Policy, raw []byte) (*Policy, error) {
	cp, err := s.policyCheckpoint(p)
	if err != nil {
		return nil, err
	}
	s.pending = cp
	return s.claim(p, raw)
}

// claim writes the policy file exclusively. Losing the race to another writer
// means the sequence is already occupied: the same digest is a success, a
// different digest is a conflict and marks the fork.
func (s *Store) claim(p *Policy, raw []byte) (*Policy, error) {
	_, err := fsutil.CreateFileExclusive(s.policyPath(p.Seq), raw, 0o600)
	if err == nil {
		return p, nil
	}
	if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	existing, err := s.readPolicy(p.Seq)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return nil, fmt.Errorf("%w: policy file for seq %d disappeared during install", ErrInvalid, p.Seq)
	}
	digest, err := p.Digest()
	if err != nil {
		return nil, err
	}
	have, err := existing.Digest()
	if err != nil {
		return nil, err
	}
	if have == digest {
		return existing, nil
	}
	return nil, s.markFork(p.Seq, have, digest)
}

func (s *Store) markFork(seq int64, installed, received string) error {
	body, err := json.Marshal(map[string]any{"seq": seq, "installed": installed, "received": received})
	if err != nil {
		return err
	}
	if _, werr := fsutil.WriteFileAtomic(s.forkPath(), body, 0o600); werr != nil {
		return fmt.Errorf("%w: seq %d installed %s received %s (fork marker not written: %v)",
			ErrConflict, seq, installed, received, werr)
	}
	return fmt.Errorf("%w: seq %d installed %s received %s", ErrConflict, seq, installed, received)
}

func (s *Store) readPolicy(seq int64) (*Policy, error) {
	path := s.policyPath(seq)
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: stored policy %s is not a regular file", ErrInvalid, path)
	}
	if !privateMode(fi, 0600) {
		return nil, ErrCorrupt
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p, err := Verify(raw, s.policyKey)
	if err != nil {
		return nil, err
	}
	if p.Seq != seq {
		return nil, fmt.Errorf("%w: stored policy seq %d does not match its file name", ErrInvalid, p.Seq)
	}
	return p, nil
}

func (s *Store) policyPath(seq int64) string {
	return filepath.Join(s.dir, fmt.Sprintf("%020d.json", seq))
}

func (s *Store) forkPath() string { return filepath.Join(s.dir, forkFileName) }

func (s *Store) lockPath() string { return filepath.Join(s.dir, ".lock") }
