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
	"regexp"
)

var digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// InspectGenesis verifies an existing intent journal read-only: the signed
// checkpoint is authenticated with the node public key and the journal prefix
// it covers is checked by digest. It never opens a store, locks, truncates or
// republishes storage; a journal ahead of its checkpoint or with an incomplete
// tail is reported as an error.
func InspectGenesis(dir, checkpointPath string, priv ed25519.PrivateKey) (uint64, error) {
	if len(priv) != ed25519.PrivateKeySize || !bytes.Equal(priv, ed25519.NewKeyFromSeed(priv.Seed())) {
		return 0, ErrInvalid
	}
	if err := checkDirectory(dir, false); err != nil {
		return 0, err
	}
	if err := checkFile(checkpointPath); err != nil {
		return 0, errors.Join(ErrCheckpoint, err)
	}
	raw, err := os.ReadFile(checkpointPath)
	if err != nil {
		return 0, err
	}
	cp, err := verifyCheckpointRaw(raw, priv)
	if err != nil {
		return 0, err
	}
	journal := filepath.Join(dir, "intents.journal")
	if err := checkFile(journal); err != nil {
		return 0, err
	}
	f, err := os.Open(journal)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	h := sha256.New()
	reader := bufio.NewReaderSize(f, maxLine+1)
	pub := priv.Public().(ed25519.PublicKey)
	idx := newIndex()
	var seq uint64
	for {
		line, rerr := reader.ReadSlice('\n')
		if rerr == io.EOF && len(line) == 0 {
			break
		}
		if rerr == io.EOF || rerr == bufio.ErrBufferFull || len(line) == 0 || len(line) > maxLine || line[len(line)-1] != '\n' {
			return 0, fmt.Errorf("%w: incomplete intent journal", ErrCorrupt)
		}
		if rerr != nil {
			return 0, rerr
		}
		rawEntry := line[:len(line)-1]
		e, ok := decodeEntry(rawEntry, pub)
		if !ok {
			return 0, fmt.Errorf("%w: invalid intent journal entry", ErrCorrupt)
		}
		if err := idx.apply(e, digestBytes(rawEntry), pub); err != nil {
			return 0, fmt.Errorf("%w: %v", ErrCorrupt, err)
		}
		seq++
		h.Write(line)
	}
	if seq < cp.Seq {
		return 0, ErrStorageRollback
	}
	if seq > cp.Seq {
		return 0, fmt.Errorf("%w: intent journal ahead of checkpoint", ErrCorrupt)
	}
	if got := fmt.Sprintf("sha256:%x", h.Sum(nil)); got != cp.Digest {
		return 0, ErrCorrupt
	}
	return seq, nil
}

// Inspect is an alias for InspectGenesis.
func Inspect(dir, checkpointPath string, priv ed25519.PrivateKey) (uint64, error) {
	return InspectGenesis(dir, checkpointPath, priv)
}
