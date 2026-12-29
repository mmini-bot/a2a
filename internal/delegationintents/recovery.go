package delegationintents

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// RecoveryInspection is the read-only recovery view of the intent journal.
type RecoveryInspection struct {
	CheckpointSeq    uint64
	CheckpointDigest string
	HeadSeq          uint64
	HeadDigest       string
	Ahead            bool
	PrefixDigests    []string
	GenesisDigest    string
}

// InspectRecovery verifies the intent journal and checkpoint read-only,
// allowing a verified journal ahead of its checkpoint.
func InspectRecovery(dir, checkpointPath string, priv ed25519.PrivateKey) (*RecoveryInspection, error) {
	if len(priv) != ed25519.PrivateKeySize || !bytes.Equal(priv, ed25519.NewKeyFromSeed(priv.Seed())) {
		return nil, ErrInvalid
	}
	if err := checkDirectory(dir, false); err != nil {
		return nil, err
	}
	if err := checkFile(checkpointPath); err != nil {
		return nil, errors.Join(ErrCheckpoint, err)
	}
	raw, err := os.ReadFile(checkpointPath)
	if err != nil {
		return nil, err
	}
	cp, err := verifyCheckpointRaw(raw, priv)
	if err != nil {
		return nil, err
	}
	journal := filepath.Join(dir, "intents.journal")
	if err := checkFile(journal); err != nil {
		return nil, err
	}
	f, err := os.Open(journal)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	reader := bufio.NewReaderSize(f, maxLine+1)
	pub := priv.Public().(ed25519.PublicKey)
	idx := newIndex()
	var seq uint64
	prefix := []string{}
	for {
		line, rerr := reader.ReadSlice('\n')
		if rerr == io.EOF && len(line) == 0 {
			break
		}
		if rerr == io.EOF || rerr == bufio.ErrBufferFull || len(line) == 0 || len(line) > maxLine || line[len(line)-1] != '\n' {
			return nil, fmt.Errorf("%w: incomplete intent journal", ErrCorrupt)
		}
		if rerr != nil {
			return nil, rerr
		}
		rawEntry := line[:len(line)-1]
		e, ok := decodeEntry(rawEntry, pub)
		if !ok {
			return nil, fmt.Errorf("%w: invalid intent journal entry", ErrCorrupt)
		}
		if err := idx.apply(e, digestBytes(rawEntry), pub); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCorrupt, err)
		}
		seq++
		h.Write(line)
		prefix = append(prefix, fmt.Sprintf("sha256:%x", h.Sum(nil)))
	}
	if seq < cp.Seq {
		return nil, ErrStorageRollback
	}
	var cpPrefix string
	if cp.Seq == 0 {
		cpPrefix = GenesisDigest
	} else {
		cpPrefix = prefix[cp.Seq-1]
	}
	if cpPrefix != cp.Digest {
		return nil, ErrCorrupt
	}
	headDigest := GenesisDigest
	if seq > 0 {
		headDigest = prefix[seq-1]
	}
	return &RecoveryInspection{
		CheckpointSeq: cp.Seq, CheckpointDigest: cp.Digest,
		HeadSeq: seq, HeadDigest: headDigest, Ahead: seq > cp.Seq,
		PrefixDigests: prefix, GenesisDigest: GenesisDigest,
	}, nil
}
