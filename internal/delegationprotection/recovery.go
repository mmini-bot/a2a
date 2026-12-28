package delegationprotection

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// RecoveryInspection is the read-only recovery view of a protection store.
type RecoveryInspection struct {
	CheckpointSeq    uint64
	CheckpointDigest string
	HeadSeq          uint64
	HeadDigest       string
	Ahead            bool
	PrefixDigests    []string
	GenesisDigest    string
	// Head is the verified current change and Previous the change immediately
	// before it (nil when the head is the genesis revision). Both are cloned
	// snapshots; callers never hold a live store handle.
	Head     *Change
	Previous *Change
}

// InspectRecovery verifies the protection journal and checkpoint read-only,
// reporting a verified journal ahead of its checkpoint instead of refusing it.
func InspectRecovery(dir, checkpointPath string, priv ed25519.PrivateKey) (*RecoveryInspection, error) {
	if !validPrivate(priv) || dir == "" || checkpointPath == "" {
		return nil, ErrInvalid
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	absCP, err := filepath.Abs(checkpointPath)
	if err != nil {
		return nil, err
	}
	originalDir := absDir
	realDir, err := realPath(absDir)
	if err != nil {
		return nil, err
	}
	originalParent := filepath.Dir(absCP)
	parent, err := realPath(originalParent)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(parent, filepath.Base(absCP))
	if err := checkDirectory(realDir, false); err != nil {
		return nil, err
	}
	s := &Store{
		dir:            realDir,
		originalDir:    originalDir,
		checkpointPath: path,
		originalParent: originalParent,
		priv:           bytes.Clone(priv),
		prefix:         sha256.New(),
	}
	if err := s.checkCheckpointLocation(false); err != nil {
		return nil, err
	}
	cp, err := s.readCheckpoint()
	if err != nil {
		return nil, err
	}
	journal := filepath.Join(realDir, "protection.journal")
	if err := checkFile(journal); err != nil {
		return nil, err
	}
	f, err := os.Open(journal)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return nil, err
	} else if fi.Size() > maxJournalBytes {
		return nil, ErrCorrupt
	}
	reader := bufio.NewReaderSize(f, MaxChangeBytes+1)
	var head *Change
	var previous *Change
	var headDigest string
	out := &RecoveryInspection{
		CheckpointSeq: cp.Revision, CheckpointDigest: cp.Digest,
		GenesisDigest: GenesisDigest, PrefixDigests: []string{},
	}
	for {
		line, rerr := reader.ReadSlice('\n')
		if rerr == io.EOF && len(line) == 0 {
			break
		}
		if rerr == io.EOF || rerr == bufio.ErrBufferFull || len(line) == 0 || line[len(line)-1] != '\n' {
			return nil, fmt.Errorf("%w: torn protection journal", ErrCorrupt)
		}
		if rerr != nil {
			return nil, rerr
		}
		raw := line[:len(line)-1]
		if len(raw) > MaxChangeBytes {
			return nil, ErrCorrupt
		}
		c, verr := Verify(raw, priv.Public().(ed25519.PublicKey))
		if verr != nil || (head == nil && c.Revision != 1) || (head != nil && CheckSuccessor(head, c) != nil) {
			return nil, fmt.Errorf("%w: invalid protection journal entry", ErrCorrupt)
		}
		d, derr := c.Digest()
		if derr != nil {
			return nil, ErrCorrupt
		}
		if head == nil {
			previous = nil
		} else {
			previous = cloneChange(head)
		}
		head = c
		headDigest = d
		out.PrefixDigests = append(out.PrefixDigests, d)
	}
	if head == nil {
		return nil, fmt.Errorf("%w: empty protection journal", ErrCorrupt)
	}
	out.HeadSeq = head.Revision
	out.HeadDigest = headDigest
	out.Head = cloneChange(head)
	out.Previous = cloneChange(previous)
	if out.HeadSeq < out.CheckpointSeq {
		return nil, ErrStorageRollback
	}
	out.Ahead = out.HeadSeq > out.CheckpointSeq
	if out.Ahead && out.CheckpointSeq > 0 && out.CheckpointSeq <= uint64(len(out.PrefixDigests)) {
		if out.PrefixDigests[out.CheckpointSeq-1] != out.CheckpointDigest {
			return nil, ErrCorrupt
		}
	}
	if !out.Ahead && out.HeadDigest != out.CheckpointDigest {
		return nil, ErrCorrupt
	}
	return out, nil
}

func cloneChange(c *Change) *Change {
	if c == nil {
		return nil
	}
	out := *c
	if c.Rules != nil {
		out.Rules = append([]Rule{}, c.Rules...)
	}
	return &out
}

// InspectHead verifies the protection store read-only and returns the current
// head change and its digest. It never opens a store handle, locks, repairs or
// republishes a checkpoint.
func InspectHead(dir, checkpointPath string, priv ed25519.PrivateKey) (*Change, string, error) {
	insp, err := InspectRecovery(dir, checkpointPath, priv)
	if err != nil {
		return nil, "", err
	}
	if insp.Head == nil {
		return nil, "", ErrCorrupt
	}
	return insp.Head, insp.HeadDigest, nil
}
