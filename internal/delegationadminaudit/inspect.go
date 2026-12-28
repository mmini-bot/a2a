package delegationadminaudit

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// Inspection is the read-only result of inspecting an administrative audit
// journal against its signed checkpoint.
type Inspection struct {
	Records          []Record
	CheckpointSeq    uint64
	CheckpointDigest string
	HeadSeq          uint64
	HeadDigest       string
	Ahead            bool
}

// Inspect verifies an existing administrative audit stream read-only and
// returns its records. It validates the node-signed checkpoint and every
// journal record and never repairs storage; a journal ahead of its checkpoint
// is reported as ErrJournalAhead.
func Inspect(dir, checkpointPath string, priv ed25519.PrivateKey) ([]Record, error) {
	insp, err := inspectStream(dir, checkpointPath, priv)
	if err != nil {
		return nil, err
	}
	if insp.Ahead {
		return nil, ErrJournalAhead
	}
	return insp.Records, nil
}

// InspectAllowAhead is Inspect but returns the validated journal records with
// Ahead set instead of refusing a journal ahead of its checkpoint. It is
// read-only: callers decide whether a recovery-capable opener is authorized.
func InspectAllowAhead(dir, checkpointPath string, priv ed25519.PrivateKey) (*Inspection, error) {
	return inspectStream(dir, checkpointPath, priv)
}

func inspectStream(dir, checkpointPath string, priv ed25519.PrivateKey) (*Inspection, error) {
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
	if err := checkDirectory(absDir, false); err != nil {
		return nil, err
	}
	if err := checkFile(absCP); err != nil {
		return nil, err
	}
	cpRaw, err := os.ReadFile(absCP)
	if err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	var cp checkpoint
	if len(cpRaw) > maxCheckpointBytes || decodeObject(cpRaw, &cp, "v", "seq", "link", "key_id", "sig") != nil ||
		cp.V != 1 || cp.KeyID != identity.Fingerprint(pub) || !digestRE.MatchString(cp.Link) || (cp.Seq == 0 && cp.Link != GenesisLink) {
		return nil, ErrCorrupt
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(cp.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != cp.Sig {
		return nil, ErrCorrupt
	}
	msg, err := jcs.Marshal(cp.unsignedCheckpoint)
	if err != nil || !ed25519.Verify(pub, msg, sig) {
		return nil, ErrCorrupt
	}
	journal := filepath.Join(absDir, "admin.journal")
	if err := checkFile(journal); err != nil {
		return nil, err
	}
	f, err := os.Open(journal)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var records []Record
	seen := map[string]bool{}
	head := Record{Link: GenesisLink}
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
		eventDigest := digest(w.Event)
		if w.Link != chainLink(w.Prev, w.Seq, eventDigest) {
			return nil, ErrCorrupt
		}
		head = Record{w.Seq, w.Prev, *e, w.Link}
		seen[e.EventID] = true
		records = append(records, head)
	}
	if head.Seq < cp.Seq {
		return nil, ErrRollback
	}
	if head.Seq > cp.Seq {
		return &Inspection{Records: records, CheckpointSeq: cp.Seq, CheckpointDigest: cp.Link, HeadSeq: head.Seq, HeadDigest: head.Link, Ahead: true}, nil
	}
	if head.Link != cp.Link {
		return nil, ErrCorrupt
	}
	return &Inspection{Records: records, CheckpointSeq: cp.Seq, CheckpointDigest: cp.Link, HeadSeq: head.Seq, HeadDigest: head.Link}, nil
}
