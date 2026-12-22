// Every successful append checkpoints the head. Between journal sync and
// checkpoint publication, the new suffix lacks independent rollback evidence.
// Callers must protect the checkpoint directory and signing key independently.
// On a platform without directory sync (DurabilityJournalOnly), checkpoint
// publication relies on that platform's journal promise: a crash may undo the
// rename, so the previous signed checkpoint remains authoritative.
package delegationadmission

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

const maxCheckpointBytes = 4 * 1024

var (
	ErrMissing    = fmt.Errorf("%w: missing admission storage", ErrInvalid)
	ErrRollback   = fmt.Errorf("%w: admission storage rollback", ErrInvalid)
	ErrCheckpoint = fmt.Errorf("%w: corrupt admission checkpoint", ErrInvalid)
)

type unsignedCheckpoint struct {
	V      int    `json:"v"`
	Seq    uint64 `json:"seq"`
	Digest string `json:"digest"`
	KeyID  string `json:"key_id"`
}
type checkpoint struct {
	unsignedCheckpoint
	Sig string `json:"sig"`
}

// Decode rejects duplicate names. Check the exact member set before Go's
// case-insensitive field matching, retaining original tokens for typed decoding.
func decodeCheckpoint(raw []byte, dst *checkpoint) error {
	names := [...]string{"v", "seq", "digest", "key_id", "sig"}
	v, err := jcs.Decode(raw)
	obj, ok := v.(map[string]any)
	if err != nil || !ok || len(obj) != len(names) {
		return ErrCheckpoint
	}
	for _, name := range names {
		if obj[name] == nil {
			return ErrCheckpoint
		}
	}
	if json.Unmarshal(raw, dst) != nil {
		return ErrCheckpoint
	}
	return nil
}

func (s *journalState) readCheckpoint() (checkpoint, error) {
	var cp checkpoint
	f, err := os.Open(s.checkpointPath)
	if err != nil {
		return cp, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxCheckpointBytes+1))
	if err != nil {
		return cp, err
	}
	pub := s.priv.Public().(ed25519.PublicKey)
	if len(raw) > maxCheckpointBytes || decodeCheckpoint(raw, &cp) != nil ||
		cp.V != 1 || cp.KeyID != identity.Fingerprint(pub) || !digestRe.MatchString(cp.Digest) ||
		(cp.Seq == 0 && cp.Digest != fmt.Sprintf("sha256:%x", sha256.Sum256(nil))) {
		return cp, ErrCheckpoint
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(cp.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != cp.Sig {
		return cp, ErrCheckpoint
	}
	msg, err := jcs.Marshal(cp.unsignedCheckpoint)
	if err != nil || !ed25519.Verify(pub, msg, sig) {
		return cp, ErrCheckpoint
	}
	return cp, nil
}

func (s *journalState) writeCheckpoint(create bool) error {
	u := unsignedCheckpoint{1, s.seq, s.digest(), identity.Fingerprint(s.priv.Public().(ed25519.PublicKey))}
	msg, err := jcs.Marshal(u)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(checkpoint{u, base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, msg))})
	if err != nil {
		return err
	}
	write := fsutil.WriteFileAtomic
	if create {
		// Publish genesis atomically without replacing a concurrent creator.
		write = fsutil.CreateFileExclusive
	}
	if _, err = write(s.checkpointPath, raw, 0600); err != nil {
		return err
	}
	s.cpSeq, s.cpDigest = u.Seq, u.Digest
	return nil
}

func (s *journalState) digest() string {
	return fmt.Sprintf("sha256:%x", s.prefix.Sum(nil))
}
