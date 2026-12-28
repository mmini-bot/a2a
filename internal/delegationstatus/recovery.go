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

// RecoveryInspection is the read-only recovery view of a status store.
type RecoveryInspection struct {
	CheckpointSeq    uint64
	CheckpointDigest string
	HeadSeq          uint64
	HeadDigest       string
	Ahead            bool
	PartialTail      bool
	NeedsRecovery    bool
	PrefixDigests    []string
	GenesisDigest    string
	// Config is the store configuration authenticated by the genesis header.
	Config Config
}

// InspectRecovery verifies the status journal and checkpoint read-only. A
// journal ahead of its checkpoint and a partial trailing line are reported so
// recovery can write its storage_recovery record before the recovery-capable
// opener truncates or republishes.
func InspectRecovery(dir, checkpointPath string, priv ed25519.PrivateKey) (*RecoveryInspection, error) {
	var zero Config
	if len(priv) != ed25519.PrivateKeySize || !bytes.Equal(priv, ed25519.NewKeyFromSeed(priv.Seed())) {
		return nil, ErrInvalid
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	journal := filepath.Join(absDir, "journal.jsonl")
	if _, err := privateFile(journal); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrMissing
		}
		return nil, err
	}
	cpRaw, err := readBounded(checkpointPath, 4096)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %w", ErrMissing, err)
		}
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	var cp checkpoint
	if verify(pub, checkpointPrefix, cpRaw, &cp) != nil || cp.Version != 1 || cp.Count == 0 || !digestPattern.MatchString(cp.Digest) {
		return nil, ErrCorrupt
	}
	_ = zero
	f, err := os.Open(journal)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	reader := bufio.NewReaderSize(f, maxLine+1)
	line, rerr := reader.ReadSlice('\n')
	if rerr == io.EOF || rerr == bufio.ErrBufferFull || len(line) == 0 || line[len(line)-1] != '\n' || len(line) > maxLine {
		return nil, ErrCorrupt
	}
	if rerr != nil {
		return nil, rerr
	}
	var e entry
	if verify(pub, journalPrefix, line[:len(line)-1], &e) != nil ||
		e.Seq != 0 || e.Kind != "header" || e.Prev != "" {
		return nil, ErrCorrupt
	}
	var g genesis
	if json.Unmarshal(e.Payload, &g) != nil || len(g.Nonce) != 32 {
		return nil, ErrCorrupt
	}
	payload, _ := json.Marshal(g)
	if !bytes.Equal(payload, e.Payload) {
		return nil, ErrCorrupt
	}
	a, err := New(g.Config)
	if err != nil {
		return nil, ErrCorrupt
	}
	head := checkpoint{Version: 1, Count: 1, Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(line))}
	firstDigest := head.Digest
	tmp := &Store{a: a}
	prefix := []string{head.Digest}
	partial := false
	for {
		line, rerr := reader.ReadSlice('\n')
		if rerr == io.EOF {
			if len(line) > 0 {
				partial = true
			}
			break
		}
		if rerr == bufio.ErrBufferFull || len(line) == 0 || line[len(line)-1] != '\n' || len(line) > maxLine {
			return nil, ErrCorrupt
		}
		if rerr != nil {
			return nil, rerr
		}
		var next entry
		if verify(pub, journalPrefix, line[:len(line)-1], &next) != nil ||
			next.Seq != head.Count || next.Prev != head.Digest || tmp.apply(next) != nil {
			return nil, ErrCorrupt
		}
		head.Count++
		head.Digest = fmt.Sprintf("sha256:%x", sha256.Sum256(line))
		prefix = append(prefix, head.Digest)
	}
	if head.Count < cp.Count {
		return nil, ErrRollback
	}
	cpPrefix := firstDigest
	if cp.Count <= uint64(len(prefix)) {
		cpPrefix = prefix[cp.Count-1]
	}
	if cp.Count == 1 {
		// prefix[0] is already the header digest.
		cpPrefix = firstDigest
	}
	if cpPrefix != cp.Digest {
		return nil, ErrRollback
	}
	out := &RecoveryInspection{
		CheckpointSeq: cp.Count, CheckpointDigest: cp.Digest,
		HeadSeq: head.Count, HeadDigest: head.Digest,
		Ahead: head.Count > cp.Count, PartialTail: partial,
		PrefixDigests: prefix, GenesisDigest: "", Config: g.Config,
	}
	out.NeedsRecovery = out.Ahead || out.PartialTail
	return out, nil
}
