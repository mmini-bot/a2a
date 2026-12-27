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

// InspectGenesis verifies an existing protection journal read-only. It checks
// the node-signed checkpoint, replays every signed change, and returns the
// current revision and the digest of the genesis change. It never repairs,
// truncates, locks or republishes storage; a journal ahead of the checkpoint
// is an error rather than being checkpointed during inspection.
func InspectGenesis(dir, checkpointPath string, priv ed25519.PrivateKey) (uint64, string, error) {
	rev, digest, _, err := InspectGenesisChange(dir, checkpointPath, priv)
	return rev, digest, err
}

// InspectGenesisChange is InspectGenesis and also returns the verified genesis
// change so callers can check its domain, node and initial profile.
func InspectGenesisChange(dir, checkpointPath string, priv ed25519.PrivateKey) (uint64, string, *Change, error) {
	if !validPrivate(priv) || dir == "" || checkpointPath == "" {
		return 0, "", nil, ErrInvalid
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return 0, "", nil, err
	}
	absCP, err := filepath.Abs(checkpointPath)
	if err != nil {
		return 0, "", nil, err
	}
	originalDir := absDir
	realDir, err := realPath(absDir)
	if err != nil {
		return 0, "", nil, err
	}
	originalParent := filepath.Dir(absCP)
	parent, err := realPath(originalParent)
	if err != nil {
		return 0, "", nil, err
	}
	path := filepath.Join(parent, filepath.Base(absCP))
	if err := checkDirectory(realDir, false); err != nil {
		return 0, "", nil, err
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
		return 0, "", nil, err
	}
	cp, err := s.readCheckpoint()
	if err != nil {
		return 0, "", nil, err
	}
	journal := filepath.Join(realDir, "protection.journal")
	if err := checkFile(journal); err != nil {
		return 0, "", nil, err
	}
	f, err := os.Open(journal)
	if err != nil {
		return 0, "", nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return 0, "", nil, err
	} else if fi.Size() > maxJournalBytes {
		return 0, "", nil, ErrCorrupt
	}
	reader := bufio.NewReaderSize(f, MaxChangeBytes+1)
	var head *Change
	var firstChange *Change
	var firstDigest string
	for {
		line, rerr := reader.ReadSlice('\n')
		if rerr == io.EOF && len(line) == 0 {
			break
		}
		if rerr == io.EOF || rerr == bufio.ErrBufferFull || len(line) == 0 || line[len(line)-1] != '\n' {
			return 0, "", nil, fmt.Errorf("%w: torn protection journal", ErrCorrupt)
		}
		if rerr != nil {
			return 0, "", nil, rerr
		}
		raw := line[:len(line)-1]
		if len(raw) > MaxChangeBytes {
			return 0, "", nil, ErrCorrupt
		}
		c, verr := Verify(raw, priv.Public().(ed25519.PublicKey))
		if verr != nil || (head == nil && c.Revision != 1) || (head != nil && CheckSuccessor(head, c) != nil) {
			return 0, "", nil, fmt.Errorf("%w: invalid protection journal entry", ErrCorrupt)
		}
		d, derr := c.Digest()
		if derr != nil {
			return 0, "", nil, ErrCorrupt
		}
		if head == nil {
			firstDigest = d
			copy := *c
			copy.Rules = append([]Rule(nil), c.Rules...)
			firstChange = &copy
		}
		head = c
	}
	if head == nil {
		return 0, "", nil, fmt.Errorf("%w: empty protection journal", ErrCorrupt)
	}
	headDigest, err := head.Digest()
	if err != nil {
		return 0, "", nil, ErrCorrupt
	}
	if head.Revision < cp.Revision {
		return 0, "", nil, ErrStorageRollback
	}
	if head.Revision > cp.Revision {
		return 0, "", nil, fmt.Errorf("%w: protection journal ahead of checkpoint", ErrCorrupt)
	}
	if cp.Digest != headDigest {
		return 0, "", nil, ErrCorrupt
	}
	return head.Revision, firstDigest, firstChange, nil
}
