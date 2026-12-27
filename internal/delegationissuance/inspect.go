package delegationissuance

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// InspectGenesis verifies an existing issuance store read-only: the signed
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
	cp, err := verifyIssuanceCheckpointRaw(raw, priv)
	if err != nil {
		return 0, err
	}
	journal := filepath.Join(dir, "issuance.journal")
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
	var seq uint64
	for {
		line, rerr := reader.ReadSlice('\n')
		if rerr == io.EOF && len(line) == 0 {
			break
		}
		if rerr == io.EOF || rerr == bufio.ErrBufferFull || len(line) > maxLine || line[len(line)-1] != '\n' {
			return 0, fmt.Errorf("%w: incomplete issuance journal", ErrCorrupt)
		}
		if rerr != nil {
			return 0, rerr
		}
		seq++
		h.Write(line)
	}
	if seq < cp.Seq {
		return 0, ErrStorageRollback
	}
	if seq > cp.Seq {
		return 0, fmt.Errorf("%w: issuance journal ahead of checkpoint", ErrCorrupt)
	}
	if got := fmt.Sprintf("sha256:%x", h.Sum(nil)); got != cp.Digest {
		return 0, ErrCorrupt
	}
	return seq, nil
}

func verifyIssuanceCheckpointRaw(raw []byte, priv ed25519.PrivateKey) (checkpoint, error) {
	var cp checkpoint
	if len(raw) > maxCheckpointBytes || decodeCheckpoint(raw, &cp) != nil ||
		cp.V != 1 || cp.KeyID != identity.Fingerprint(priv.Public().(ed25519.PublicKey)) || !digestRe.MatchString(cp.Digest) ||
		(cp.Seq == 0 && cp.Digest != fmt.Sprintf("sha256:%x", sha256.Sum256(nil))) {
		return cp, ErrCheckpoint
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(cp.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != cp.Sig {
		return cp, ErrCheckpoint
	}
	msg, err := jcs.Marshal(cp.unsignedCheckpoint)
	if err != nil || !ed25519.Verify(priv.Public().(ed25519.PublicKey), msg, sig) {
		return cp, ErrCheckpoint
	}
	return cp, nil
}
