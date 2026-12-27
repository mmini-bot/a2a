package delegationaudit

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Inspect verifies an existing receiver audit stream read-only and returns its
// records. It validates the signed checkpoint and every journal record and
// never syncs, truncates or checkpoints storage; a journal ahead of its
// checkpoint is reported as an error.
func Inspect(dir, checkpointPath string, priv ed25519.PrivateKey) ([]Record, error) {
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
			w.Seq != s.head.Seq+1 || w.Prev != s.head.Link || (w.Seq == cp.Seq && w.Link != cp.Link) {
			return nil, ErrCorrupt
		}
		e, perr := Parse(w.Event)
		if perr != nil || s.digests[e.EventID] != "" {
			return nil, ErrCorrupt
		}
		raw, cerr := e.Canonical()
		eventDigest := digest(raw)
		if cerr != nil || !bytes.Equal(raw, w.Event) || w.Link != chainLink(w.Prev, w.Seq, eventDigest) {
			return nil, ErrCorrupt
		}
		s.head = Record{w.Seq, w.Prev, *e, w.Link}
		s.digests[e.EventID] = eventDigest
		records = append(records, s.head)
	}
	if s.head.Seq < cp.Seq {
		return nil, ErrRollback
	}
	if s.head.Seq > cp.Seq {
		return nil, fmt.Errorf("%w: audit journal ahead of checkpoint", ErrCorrupt)
	}
	if s.head.Link != cp.Link {
		return nil, ErrCorrupt
	}
	return records, nil
}
