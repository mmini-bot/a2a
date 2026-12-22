package delegationpolicy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

var (
	ErrMissing         = fmt.Errorf("%w: missing policy storage", ErrInvalid)
	ErrCheckpoint      = fmt.Errorf("%w: corrupt policy checkpoint", ErrInvalid)
	ErrStorageRollback = fmt.Errorf("%w: policy storage rollback", ErrInvalid)
	ErrCorrupt         = fmt.Errorf("%w: corrupt policy storage", ErrInvalid)
	genesisDigest      = fmt.Sprintf("sha256:%x", sha256.Sum256(nil))
)

const maxCheckpointBytes = 4 * 1024

type unsignedCheckpoint struct {
	V      int    `json:"v"`
	Seq    int64  `json:"seq"`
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

func (s *Store) readCheckpoint() (unsignedCheckpoint, error) {
	var cp checkpoint
	fi, err := os.Lstat(s.checkpointPath)
	if err != nil {
		return unsignedCheckpoint{}, fmt.Errorf("%w: %w", ErrCheckpoint, err)
	}
	if !fi.Mode().IsRegular() || !privateMode(fi, 0600) {
		return unsignedCheckpoint{}, ErrCheckpoint
	}
	f, err := os.Open(s.checkpointPath)
	if err != nil {
		return unsignedCheckpoint{}, fmt.Errorf("%w: %w", ErrCheckpoint, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxCheckpointBytes+1))
	if err != nil {
		return unsignedCheckpoint{}, fmt.Errorf("%w: %w", ErrCheckpoint, err)
	}
	pub := s.priv.Public().(ed25519.PublicKey)
	if len(raw) > maxCheckpointBytes || decodeCheckpoint(raw, &cp) != nil ||
		cp.Seq < 0 || cp.V != 1 || cp.KeyID != identity.Fingerprint(pub) || !digestRe.MatchString(cp.Digest) ||
		(cp.Seq == 0 && cp.Digest != genesisDigest) {
		return cp.unsignedCheckpoint, ErrCheckpoint
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(cp.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != cp.Sig {
		return cp.unsignedCheckpoint, ErrCheckpoint
	}
	msg, err := jcs.Marshal(cp.unsignedCheckpoint)
	if err != nil || !ed25519.Verify(pub, msg, sig) {
		return cp.unsignedCheckpoint, ErrCheckpoint
	}
	return cp.unsignedCheckpoint, nil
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
	parent, err := realPath(filepath.Dir(s.checkpointPath))
	if err != nil || parent != filepath.Dir(s.checkpointPath) {
		return ErrInvalid
	}
	path, err := realPath(s.checkpointPath)
	if err != nil || path != s.checkpointPath {
		return ErrCheckpoint
	}
	policy, err := os.Stat(s.dir)
	if err != nil && !(allowMissing && os.IsNotExist(err)) {
		return err
	}
	// Exact component comparisons cover missing directories. For existing
	// aliases, let the filesystem decide whether two spellings are equal.
	for {
		if path == s.dir {
			return ErrInvalid
		}
		candidate, err := os.Stat(path)
		if err == nil {
			if policy != nil && os.SameFile(policy, candidate) {
				return ErrInvalid
			}
			if path == parent {
				if s.checkpointParent != nil && !os.SameFile(s.checkpointParent, candidate) {
					return ErrInvalid
				}
				s.checkpointParent = candidate
			}
		} else if !os.IsNotExist(err) {
			return err
		} else if path == parent && s.checkpointParent != nil {
			return ErrInvalid
		}
		next := filepath.Dir(path)
		if next == path {
			return nil
		}
		path = next
	}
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
		return invalidf("unsafe policy directory %s", path)
	}
	return nil
}

func newStore(dir, path string, priv ed25519.PrivateKey, policyKey ed25519.PublicKey, create bool) (*Store, error) {
	if len(policyKey) != ed25519.PublicKeySize || dir == "" || path == "" || len(priv) != ed25519.PrivateKeySize || !bytes.Equal(priv, ed25519.NewKeyFromSeed(priv.Seed())) {
		return nil, ErrInvalid
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dir, err = realPath(dir)
	if err != nil {
		return nil, err
	}
	parent, err := realPath(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	path = filepath.Join(parent, filepath.Base(path))
	s := &Store{dir: dir, checkpointPath: path}
	if err := s.checkCheckpointLocation(true); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(path)
	if err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, ErrCheckpoint
	}
	if create && err == nil {
		return nil, os.ErrExist
	}
	if !create && os.IsNotExist(err) {
		return nil, ErrMissing
	}
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, d := range []string{dir, parent} {
		if err := checkDirectory(d, create); err != nil {
			return nil, err
		}
	}
	s.priv = bytes.Clone(priv)
	s.policyKey = bytes.Clone(policyKey)
	return s, nil
}

// CreateStore initializes empty storage. Protect the checkpoint and key
// independently. Restoring both files and checkpoint can hide a rollback.
// Retry CreateStore if no checkpoint remains. It settles pending directory
// syncs even if the directories or lock already exist. If a checkpoint
// remains, use OpenStore to validate it and sync its parent.
func CreateStore(dir, checkpointPath string, priv ed25519.PrivateKey, policyKey ed25519.PublicKey) (*Store, error) {
	s, err := newStore(dir, checkpointPath, priv, policyKey, true)
	if err != nil {
		return nil, err
	}
	if _, err := fsutil.CreateFileExclusive(s.lockPath(), nil, 0600); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err := checkDirectory(s.dir, false); err != nil {
		return nil, err
	}
	unlock, err := lockStore(s.lockPath())
	if err != nil {
		return nil, err
	}
	defer unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".") {
			return nil, invalidf("policy store already contains %q", e.Name())
		}
	}
	if _, err := fsutil.SyncDir(s.dir); err != nil {
		return nil, err
	}
	cp := unsignedCheckpoint{1, 0, genesisDigest, identity.Fingerprint(s.priv.Public().(ed25519.PublicKey))}
	if err := s.publish(cp, true); err != nil {
		return nil, err
	}
	return s, nil
}

// OpenStore verifies the entire chain before checkpointing any suffix left
// by an interrupted install. Until publication that suffix has no independent
// rollback protection. Recovery authenticates every policy with policyKey.
func OpenStore(dir, checkpointPath string, priv ed25519.PrivateKey, policyKey ed25519.PublicKey) (*Store, error) {
	s, err := newStore(dir, checkpointPath, priv, policyKey, false)
	if err != nil {
		return nil, err
	}
	unlock, err := lockStore(s.lockPath())
	if err != nil {
		return nil, err
	}
	defer unlock()
	cp, err := s.readCheckpoint()
	if err != nil {
		return nil, err
	}
	head, err := s.verifyChain(cp)
	if err != nil {
		return nil, err
	}
	s.accepted = cp
	if head != nil && head.Seq > cp.Seq {
		err = s.advance(head)
	} else {
		err = s.syncCheckpointDir()
	}
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) verifyChain(cp unsignedCheckpoint) (*Policy, error) {
	seqs, err := s.History()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	if int64(len(seqs)) < cp.Seq {
		return nil, ErrStorageRollback
	}
	var prev *Policy
	for _, seq := range seqs {
		cur, err := s.readPolicy(seq)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCorrupt, err)
		}
		if cur == nil {
			return nil, fmt.Errorf("%w: missing policy at seq %d", ErrCorrupt, seq)
		}
		if prev != nil {
			if err := CheckSuccessor(prev, cur); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrCorrupt, err)
			}
		}
		if seq == cp.Seq {
			d, err := cur.Digest()
			if err != nil || d != cp.Digest {
				return nil, ErrCorrupt
			}
		}
		prev = cur
	}
	return prev, nil
}

func (s *Store) policyCheckpoint(p *Policy) (unsignedCheckpoint, error) {
	d, err := p.Digest()
	return unsignedCheckpoint{1, p.Seq, d, identity.Fingerprint(s.priv.Public().(ed25519.PublicKey))}, err
}

func (s *Store) advance(head *Policy) error {
	cp, err := s.policyCheckpoint(head)
	if err != nil {
		return err
	}
	// CreateFileExclusive syncs file contents before linking. Settle the
	// directory again on retry or recovery after a failed link sync.
	if _, err := fsutil.SyncDir(s.dir); err != nil {
		return err
	}
	return s.publish(cp, false)
}

func (s *Store) publish(u unsignedCheckpoint, create bool) error {
	msg, err := jcs.Marshal(u)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(checkpoint{u, base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, msg))})
	if err != nil {
		return err
	}
	// Genesis reaches here after the policy directory has been created and synced.
	if err := s.checkCheckpointLocation(false); err != nil {
		return err
	}
	if create {
		err = s.createGenesis(raw)
	} else {
		_, err = fsutil.WriteFileAtomic(s.checkpointPath, raw, 0600)
		if err != nil {
			// Remember a visible rename before releasing the lock. Any later
			// change to this checkpoint must be treated as a stale handle.
			if visible, readErr := s.readCheckpoint(); readErr == nil && visible == u {
				s.accepted = u
				s.pending = unsignedCheckpoint{}
				s.unsettled = true
			}
		}
	}
	if err != nil {
		return err
	}
	s.accepted = u
	s.pending = unsignedCheckpoint{}
	return nil
}

// Stage under a unique name so only a successful link authorizes cleanup
// of the public name. Different stores can sign identical genesis bytes.
func (s *Store) createGenesis(raw []byte) error {
	path := s.checkpointPath
	parent := filepath.Dir(path)
	tmp := filepath.Join(parent, ".genesis-"+rand.Text())
	_, err := fsutil.CreateFileExclusive(tmp, raw, 0600)
	if errors.Is(err, os.ErrExist) {
		return err
	}
	defer os.Remove(tmp)
	if err != nil {
		return err
	}
	if err := checkDirectory(parent, false); err != nil {
		return err
	}
	staged, err := os.Stat(tmp)
	if err != nil {
		return err
	}
	if err := s.checkCheckpointLocation(false); err != nil {
		return err
	}
	if err := os.Link(tmp, path); err != nil {
		return err
	}
	if err = os.Remove(tmp); err == nil {
		err = s.syncCheckpointDir()
	}
	if err != nil {
		if current, statErr := os.Lstat(path); statErr == nil && os.SameFile(staged, current) && os.Remove(path) == nil {
			_ = s.syncCheckpointDir()
		}
	}
	return err
}
