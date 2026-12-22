// Every successful append checkpoints the head. Between journal sync and
// checkpoint publication, the new suffix lacks independent rollback evidence.
// Callers must protect the checkpoint directory and signing key independently.
// On a platform without directory sync (DurabilityJournalOnly), checkpoint
// publication relies on that platform's journal promise: a crash may undo the
// rename, so the previous signed checkpoint remains authoritative.
package delegationavailability

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

const maxCheckpointBytes = 4 * 1024

var (
	digestRe           = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
	ErrCorrupt         = fmt.Errorf("%w: corrupt revocation journal", ErrInvalid)
	ErrMissing         = fmt.Errorf("%w: missing revocation storage", ErrInvalid)
	ErrStorageRollback = fmt.Errorf("%w: revocation storage rollback", ErrInvalid)
	ErrCheckpoint      = fmt.Errorf("%w: corrupt revocation checkpoint", ErrInvalid)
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
	if err != nil || !exactObject(v, names[:]) {
		return ErrCheckpoint
	}
	if json.Unmarshal(raw, dst) != nil {
		return ErrCheckpoint
	}
	return nil
}

func (s *Store) readCheckpoint() (checkpoint, error) {
	var cp checkpoint
	if err := s.checkCheckpointLocation(false); err != nil {
		return cp, err
	}
	if err := checkFile(s.checkpointPath); err != nil {
		return cp, errors.Join(ErrCheckpoint, err)
	}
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

func (s *Store) writeCheckpoint(create bool) error {
	u := unsignedCheckpoint{1, s.seq, s.digest(), identity.Fingerprint(s.priv.Public().(ed25519.PublicKey))}
	msg, err := jcs.Marshal(u)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(checkpoint{u, base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, msg))})
	if err != nil {
		return err
	}
	if err := s.checkCheckpointLocation(create); err != nil {
		return err
	}
	write := fsutil.WriteFileAtomic
	if create {
		// Publish genesis atomically without replacing a concurrent creator.
		write = fsutil.CreateFileExclusive
	}
	if _, err = write(s.checkpointPath, raw, 0600); err != nil {
		// A failed directory sync can leave the new checkpoint visible.
		if visible, e := s.readCheckpoint(); e == nil && visible.unsignedCheckpoint == u {
			s.accepted = u
		}
		return err
	}
	s.accepted = u
	return nil
}

func (s *Store) digest() string {
	return fmt.Sprintf("sha256:%x", s.prefix.Sum(nil))
}

func privateMode(fi os.FileInfo, want os.FileMode) bool {
	return runtime.GOOS == "windows" || fi.Mode().Perm() == want
}

// realPath resolves the longest existing prefix before adding missing components.
func realPath(path string) (string, error) {
	prefix := path
	for {
		_, err := os.Lstat(prefix)
		if err == nil {
			break
		}
		if !os.IsNotExist(err) || filepath.Dir(prefix) == prefix {
			return "", err
		}
		prefix = filepath.Dir(prefix)
	}
	real, err := filepath.EvalSymlinks(prefix)
	if err != nil {
		return "", err
	}
	tail, err := filepath.Rel(prefix, path)
	if err != nil {
		return "", err
	}
	return filepath.Join(real, tail), nil
}

// The stored paths are canonical. Resolve both again because an ancestor
// may have been replaced since the handle was opened.
func (s *Store) checkCheckpointLocation(allowMissing bool) error {
	if err := checkDirectory(filepath.Dir(s.checkpointPath), allowMissing); err != nil {
		return err
	}
	parent, err := realPath(s.originalParent)
	if err != nil || parent != filepath.Dir(s.checkpointPath) {
		return ErrInvalid
	}
	path, err := realPath(s.checkpointPath)
	if err != nil || path != s.checkpointPath {
		return ErrCheckpoint
	}
	if real, err := realPath(s.dir); err != nil || real != s.dir {
		return ErrInvalid
	}
	if err := rejectAncestor(s.dir, parent); err != nil {
		return err
	}
	if err := rejectAncestor(parent, s.dir); err != nil {
		return err
	}
	info, err := os.Stat(parent)
	if allowMissing && os.IsNotExist(err) && s.checkpointParent == nil {
		return nil
	}
	if err != nil {
		return err
	}
	if s.checkpointParent != nil && !os.SameFile(s.checkpointParent, info) {
		return ErrInvalid
	}
	s.checkpointParent = info
	return nil
}

func (s *Store) syncCheckpointDir() error {
	if err := s.checkCheckpointLocation(false); err != nil {
		return err
	}
	_, err := fsutil.SyncDir(filepath.Dir(s.checkpointPath))
	return err
}

func checkDirectory(path string, allowMissing bool) error {
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		if allowMissing {
			return nil
		}
		return ErrMissing
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() || !privateMode(fi, 0700) {
		return fmt.Errorf("%w: unsafe directory %s", ErrInvalid, path)
	}
	return nil
}

// rejectAncestor checks resolved names and filesystem identities. For missing
// directories conservatively reject case aliases before publishing the lock.
func rejectAncestor(dir, child string) error {
	info, err := os.Stat(dir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for p := child; ; p = filepath.Dir(p) {
		if strings.EqualFold(dir, p) {
			return ErrCheckpoint
		}
		if info != nil {
			fi, err := os.Stat(p)
			if err == nil && os.SameFile(info, fi) {
				return ErrCheckpoint
			}
			if err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		if filepath.Dir(p) == p {
			return nil
		}
	}
}
