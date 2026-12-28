package delegationaudit

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"io"
	"os"
	"path/filepath"
)

// RecoveryInspection is the read-only recovery view of the receiver audit
// stream, including every verified record and its link.
type RecoveryInspection struct {
	Records          []Record
	CheckpointSeq    uint64
	CheckpointDigest string
	HeadSeq          uint64
	HeadDigest       string
	Ahead            bool
	PrefixDigests    []string
	GenesisDigest    string
}

// InspectRecovery verifies an existing receiver audit stream read-only and
// reports a journal ahead of its checkpoint instead of refusing it.
func InspectRecovery(dir, checkpointPath string, priv ed25519.PrivateKey) (*RecoveryInspection, error) {
	if dir == "" || checkpointPath == "" || len(priv) != ed25519.PrivateKeySize || !bytes.Equal(priv, ed25519.NewKeyFromSeed(priv.Seed())) {
		return nil, invalid("private key")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	absCP, err := filepath.Abs(checkpointPath)
	if err != nil {
		return nil, err
	}
	s := &Stream{path: absCP, priv: bytes.Clone(priv), digests: make(map[string]string), head: Record{Link: GenesisLink}, cpLink: GenesisLink}
	cp, err := s.readCheckpoint()
	if err != nil {
		return nil, err
	}
	journal := filepath.Join(absDir, "audit.journal")
	f, err := os.Open(journal)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var records []Record
	prefix := []string{}
	head := Record{Link: GenesisLink}
	seen := map[string]bool{}
	reader := bufio.NewReaderSize(f, MaxRecordBytes+1)
	for {
		line, rerr := reader.ReadSlice('\n')
		if rerr == io.EOF && len(line) == 0 {
			break
		}
		if rerr == io.EOF || rerr == bufio.ErrBufferFull || len(line) > MaxRecordBytes {
			return nil, ErrCorrupt
		}
		if rerr != nil {
			return nil, rerr
		}
		var w wireRecord
		if decodeObject(line, &w, "seq", "prev", "event", "link") != nil ||
			w.Seq != head.Seq+1 || w.Prev != head.Link || (w.Seq == cp.Seq && w.Link != cp.Link) {
			return nil, ErrCorrupt
		}
		e, perr := Parse(w.Event)
		if perr != nil || seen[e.EventID] {
			return nil, ErrCorrupt
		}
		raw, cerr := e.Canonical()
		eventDigest := digest(raw)
		if cerr != nil || !bytes.Equal(raw, w.Event) || w.Link != chainLink(w.Prev, w.Seq, eventDigest) {
			return nil, ErrCorrupt
		}
		head = Record{w.Seq, w.Prev, *e, w.Link}
		seen[e.EventID] = true
		records = append(records, head)
		prefix = append(prefix, w.Link)
	}
	if head.Seq < cp.Seq {
		return nil, ErrRollback
	}
	if head.Seq == cp.Seq && head.Link != cp.Link {
		return nil, ErrCorrupt
	}
	if cp.Seq > 0 && cp.Seq <= uint64(len(prefix)) && prefix[cp.Seq-1] != cp.Link {
		return nil, ErrCorrupt
	}
	return &RecoveryInspection{
		Records: records, CheckpointSeq: cp.Seq, CheckpointDigest: cp.Link,
		HeadSeq: head.Seq, HeadDigest: head.Link, Ahead: head.Seq > cp.Seq,
		PrefixDigests: prefix, GenesisDigest: GenesisLink,
	}, nil
}
