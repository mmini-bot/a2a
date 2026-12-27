package delegationstatus

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// InspectGenesis verifies an existing status store read-only: the signed
// checkpoint and every signed journal entry are authenticated with the node
// public key. It never opens a store, locks, truncates a torn tail, republishes
// a checkpoint or repairs storage. A journal ahead of its checkpoint or with an
// incomplete tail is reported as an error.
func InspectGenesis(dir, checkpointPath string, priv ed25519.PrivateKey) (Config, string, uint64, error) {
	var zero Config
	if len(priv) != ed25519.PrivateKeySize || !bytes.Equal(priv, ed25519.NewKeyFromSeed(priv.Seed())) {
		return zero, "", 0, ErrInvalid
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return zero, "", 0, err
	}
	journal := filepath.Join(absDir, "journal.jsonl")
	if _, err := privateFile(journal); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return zero, "", 0, ErrMissing
		}
		return zero, "", 0, err
	}
	cpRaw, err := readBounded(checkpointPath, 4096)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return zero, "", 0, fmt.Errorf("%w: %w", ErrMissing, err)
		}
		return zero, "", 0, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	var cp checkpoint
	if verify(pub, checkpointPrefix, cpRaw, &cp) != nil || cp.Version != 1 || cp.Count == 0 || !digestPattern.MatchString(cp.Digest) {
		return zero, "", 0, ErrCorrupt
	}
	f, err := os.Open(journal)
	if err != nil {
		return zero, "", 0, err
	}
	defer f.Close()
	reader := bufio.NewReaderSize(f, maxLine+1)
	line, rerr := reader.ReadSlice('\n')
	if rerr == io.EOF || rerr == bufio.ErrBufferFull || len(line) == 0 || line[len(line)-1] != '\n' || len(line) > maxLine {
		return zero, "", 0, ErrCorrupt
	}
	if rerr != nil {
		return zero, "", 0, rerr
	}
	var e entry
	if verify(pub, journalPrefix, line[:len(line)-1], &e) != nil ||
		e.Seq != 0 || e.Kind != "header" || e.Prev != "" {
		return zero, "", 0, ErrCorrupt
	}
	var g genesis
	if json.Unmarshal(e.Payload, &g) != nil || len(g.Nonce) != 32 {
		return zero, "", 0, ErrCorrupt
	}
	payload, _ := json.Marshal(g)
	if !bytes.Equal(payload, e.Payload) {
		return zero, "", 0, ErrCorrupt
	}
	a, err := New(g.Config)
	if err != nil {
		return zero, "", 0, ErrCorrupt
	}
	head := checkpoint{Version: 1, Count: 1, Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(line))}
	first := head.Digest
	tmp := &Store{a: a}
	for {
		line, rerr := reader.ReadSlice('\n')
		if rerr == io.EOF && len(line) == 0 {
			break
		}
		if rerr == io.EOF || rerr == bufio.ErrBufferFull || len(line) == 0 || line[len(line)-1] != '\n' || len(line) > maxLine {
			return zero, "", 0, ErrCorrupt
		}
		if rerr != nil {
			return zero, "", 0, rerr
		}
		var next entry
		if verify(pub, journalPrefix, line[:len(line)-1], &next) != nil ||
			next.Seq != head.Count || next.Prev != head.Digest || tmp.apply(next) != nil {
			return zero, "", 0, ErrCorrupt
		}
		head.Count++
		head.Digest = fmt.Sprintf("sha256:%x", sha256.Sum256(line))
		if head.Count == cp.Count && head != cp {
			return zero, "", 0, ErrRollback
		}
	}
	if head.Count < cp.Count {
		return zero, "", 0, ErrRollback
	}
	if head.Count > cp.Count {
		return zero, "", 0, fmt.Errorf("%w: status journal ahead of checkpoint", ErrCorrupt)
	}
	if head != cp {
		return zero, "", 0, ErrRollback
	}
	return g.Config, first, head.Count, nil
}
