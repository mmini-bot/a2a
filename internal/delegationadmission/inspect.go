package delegationadmission

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// InspectGenesis verifies an existing admission store read-only: each of its
// four signed checkpoints is authenticated with the node public key and the
// journal prefix it covers is checked by digest. It never opens the store,
// creates a lock, truncates a torn tail, republishes a checkpoint or publishes
// queued audit events. A journal ahead of its checkpoint or with an incomplete
// tail is reported as an error.
func InspectGenesis(dir, checkpointPath string, priv ed25519.PrivateKey, _ *delegationaudit.Stream) (uint64, error) {
	if len(priv) != ed25519.PrivateKeySize || !bytes.Equal(priv, ed25519.NewKeyFromSeed(priv.Seed())) {
		return 0, ErrInvalid
	}
	if err := checkMode(dir, 0o700); err != nil {
		return 0, err
	}
	var total uint64
	for _, j := range []struct {
		journal, checkpoint string
	}{
		{filepath.Join(dir, "admission.journal"), checkpointPath},
		{filepath.Join(dir, rejectionFileName), checkpointPath + ".rejections"},
		{filepath.Join(dir, outcomeFileName), checkpointPath + ".outcomes"},
		{filepath.Join(dir, fenceFileName), checkpointPath + fenceCheckpointSuffix},
	} {
		seq, err := inspectGenesisJournal(j.journal, j.checkpoint, priv)
		if err != nil {
			return 0, err
		}
		total += seq
	}
	return total, nil
}

func inspectGenesisJournal(journalPath, checkpointPath string, priv ed25519.PrivateKey) (uint64, error) {
	if err := checkMode(checkpointPath, 0o600); err != nil {
		return 0, errors.Join(ErrCheckpoint, err)
	}
	cpRaw, err := os.ReadFile(checkpointPath)
	if err != nil {
		return 0, errors.Join(ErrCheckpoint, err)
	}
	var cp checkpoint
	if len(cpRaw) > maxCheckpointBytes || decodeCheckpoint(cpRaw, &cp) != nil ||
		cp.V != 1 || cp.KeyID != identity.Fingerprint(priv.Public().(ed25519.PublicKey)) || !digestRe.MatchString(cp.Digest) ||
		(cp.Seq == 0 && cp.Digest != fmt.Sprintf("sha256:%x", sha256.Sum256(nil))) {
		return 0, ErrCheckpoint
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(cp.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != cp.Sig {
		return 0, ErrCheckpoint
	}
	msg, err := jcs.Marshal(cp.unsignedCheckpoint)
	if err != nil || !ed25519.Verify(priv.Public().(ed25519.PublicKey), msg, sig) {
		return 0, ErrCheckpoint
	}
	if err := checkMode(journalPath, 0o600); err != nil {
		return 0, err
	}
	raw, err := os.ReadFile(journalPath)
	if err != nil {
		return 0, err
	}
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		return 0, fmt.Errorf("%w: incomplete journal tail", ErrCorrupt)
	}
	var seq uint64
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		seq++
	}
	if seq < cp.Seq {
		return 0, ErrRollback
	}
	if seq > cp.Seq {
		return 0, fmt.Errorf("%w: journal ahead of checkpoint", ErrCorrupt)
	}
	if got := fmt.Sprintf("sha256:%x", sha256.Sum256(raw)); got != cp.Digest {
		return 0, ErrCorrupt
	}
	return seq, nil
}
