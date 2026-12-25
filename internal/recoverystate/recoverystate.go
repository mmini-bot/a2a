// Package recoverystate provides the independently protected recovery
// checkpoint used by legacy mutable stores. It records the expected storage
// identity and the highest committed store state so a restored older copy,
// missing store, or tampered checkpoint fails closed.
package recoverystate

import (
	"bytes"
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
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

const (
	maxCheckpointBytes = 4 * 1024
	maxValue           = 1<<53 - 1
	identityFileName   = ".storage-identity"
)

var (
	// ErrInvalid is the base error for a refused recovery state operation.
	ErrInvalid = errors.New("recovery state: invalid")
	// ErrMissing means the store, identity marker, or checkpoint is absent.
	ErrMissing = fmt.Errorf("%w: missing recovery state", ErrInvalid)
	// ErrCheckpoint means the checkpoint or identity file is corrupt or stale.
	ErrCheckpoint = fmt.Errorf("%w: corrupt recovery checkpoint", ErrInvalid)
	// ErrStorageRollback means the store is older than the checkpoint.
	ErrStorageRollback = fmt.Errorf("%w: storage rollback", ErrInvalid)
	// ErrStorageIdentity means the store identity differs from the checkpoint.
	ErrStorageIdentity = fmt.Errorf("%w: storage identity mismatch", ErrInvalid)
	// ErrCorrupt means the store contents disagree with the checkpoint.
	ErrCorrupt = fmt.Errorf("%w: storage does not match recovery state", ErrInvalid)
)

var (
	digestRe  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	keyIDRe   = regexp.MustCompile(`^sha256:[0-9a-f]{32}$`)
	kindRe    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	storeIDRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

// Config names the two independent locations and the signing key. The
// checkpoint path must be outside the mutable store directory and protected
// independently by the caller.
type Config struct {
	Kind           string
	Dir            string
	CheckpointPath string
	PrivateKey     ed25519.PrivateKey
}

// Head is the state a store reports for comparison with its checkpoint.
type Head struct {
	Revision uint64
	Count    uint64
	Digest   string
}

type unsignedCheckpoint struct {
	V        int    `json:"v"`
	Kind     string `json:"kind"`
	StoreID  string `json:"store_id"`
	Revision uint64 `json:"revision"`
	Count    uint64 `json:"count"`
	Digest   string `json:"digest"`
	KeyID    string `json:"key_id"`
}

type checkpoint struct {
	unsignedCheckpoint
	Sig string `json:"sig"`
}

type identityDoc struct {
	V       int    `json:"v"`
	Kind    string `json:"kind"`
	StoreID string `json:"store_id"`
}

// State is an opened, validated checkpoint handle. It is not safe for
// concurrent use by itself; the owning store serializes its operations.
type State struct {
	cfg Config
	cp  checkpoint
}

// EmptyDigest is the sha256 digest of the empty byte string, used as the
// genesis digest for an empty store.
func EmptyDigest() string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(nil))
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

func isWithin(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func prepare(cfg Config) (Config, error) {
	if cfg.Kind == "" || !kindRe.MatchString(cfg.Kind) || cfg.Dir == "" || cfg.CheckpointPath == "" ||
		len(cfg.PrivateKey) != ed25519.PrivateKeySize || !bytes.Equal(cfg.PrivateKey, ed25519.NewKeyFromSeed(cfg.PrivateKey.Seed())) {
		return Config{}, ErrInvalid
	}
	dir, err := filepath.Abs(cfg.Dir)
	if err != nil {
		return Config{}, err
	}
	path, err := filepath.Abs(cfg.CheckpointPath)
	if err != nil {
		return Config{}, err
	}
	dir, err = realPath(dir)
	if err != nil {
		return Config{}, err
	}
	parent, err := realPath(filepath.Dir(path))
	if err != nil {
		return Config{}, err
	}
	path = filepath.Join(parent, filepath.Base(path))
	cfg.Dir = dir
	cfg.CheckpointPath = path
	if isWithin(dir, parent) || isWithin(parent, dir) || strings.EqualFold(dir, parent) {
		return Config{}, ErrInvalid
	}
	// Existing aliases (case or filesystem identity) are rejected too.
	if di, derr := os.Stat(dir); derr == nil {
		for p := parent; ; p = filepath.Dir(p) {
			if strings.EqualFold(dir, p) {
				return Config{}, ErrInvalid
			}
			if pi, perr := os.Stat(p); perr == nil && os.SameFile(di, pi) {
				return Config{}, ErrInvalid
			}
			if filepath.Dir(p) == p {
				break
			}
		}
	}
	return cfg, nil
}

func (s *State) identityPath() string { return filepath.Join(s.cfg.Dir, identityFileName) }

func (s *State) checkLocation(allowMissing bool) error {
	dir, err := realPath(s.cfg.Dir)
	if err != nil {
		if os.IsNotExist(err) && allowMissing {
			return nil
		}
		return err
	}
	if dir != s.cfg.Dir {
		return ErrInvalid
	}
	parentPath := filepath.Dir(s.cfg.CheckpointPath)
	parent, err := realPath(parentPath)
	if err != nil {
		if os.IsNotExist(err) && allowMissing {
			return nil
		}
		return err
	}
	if parent != parentPath {
		return ErrInvalid
	}
	if isWithin(s.cfg.Dir, parentPath) || isWithin(parentPath, s.cfg.Dir) {
		return ErrInvalid
	}
	for _, p := range []string{s.cfg.Dir, parentPath} {
		fi, err := os.Lstat(p)
		if os.IsNotExist(err) && allowMissing {
			continue
		}
		if err != nil {
			return err
		}
		if !fi.IsDir() || !privateMode(fi, 0o700) {
			return ErrInvalid
		}
	}
	if fi, err := os.Lstat(s.cfg.CheckpointPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || !privateMode(fi, 0o600) {
			return ErrCheckpoint
		}
	} else if !os.IsNotExist(err) {
		return err
	} else if !allowMissing {
		return ErrMissing
	}
	return nil
}

func exactObject(v any, names ...string) (map[string]any, bool) {
	obj, ok := v.(map[string]any)
	if !ok || len(obj) != len(names) {
		return nil, false
	}
	for _, name := range names {
		if obj[name] == nil {
			return nil, false
		}
	}
	return obj, true
}

func decodeCheckpoint(raw []byte, dst *checkpoint) error {
	names := [...]string{"v", "kind", "store_id", "revision", "count", "digest", "key_id", "sig"}
	v, err := jcs.Decode(raw)
	if err != nil {
		return ErrCheckpoint
	}
	if _, ok := exactObject(v, names[:]...); !ok {
		return ErrCheckpoint
	}
	if json.Unmarshal(raw, dst) != nil {
		return ErrCheckpoint
	}
	return nil
}

func (s *State) readCheckpoint() (checkpoint, error) {
	var cp checkpoint
	if err := s.checkLocation(false); err != nil {
		return cp, err
	}
	fi, err := os.Lstat(s.cfg.CheckpointPath)
	if err != nil {
		return cp, err
	}
	if !fi.Mode().IsRegular() || !privateMode(fi, 0o600) {
		return cp, ErrCheckpoint
	}
	raw, err := readBounded(s.cfg.CheckpointPath, maxCheckpointBytes)
	if err != nil {
		return cp, err
	}
	pub := s.cfg.PrivateKey.Public().(ed25519.PublicKey)
	if len(raw) > maxCheckpointBytes || decodeCheckpoint(raw, &cp) != nil ||
		cp.V != 1 || cp.Kind != s.cfg.Kind || cp.KeyID != identity.Fingerprint(pub) ||
		!digestRe.MatchString(cp.Digest) || !storeIDRe.MatchString(cp.StoreID) ||
		cp.Revision > maxValue || cp.Count > maxValue {
		return cp, ErrCheckpoint
	}
	if ids.ValidateUUIDv7(cp.StoreID) != nil || cp.StoreID != strings.ToLower(cp.StoreID) {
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

func decodeIdentity(raw []byte, dst *identityDoc) error {
	names := [...]string{"v", "kind", "store_id"}
	v, err := jcs.Decode(raw)
	if err != nil {
		return ErrStorageIdentity
	}
	if _, ok := exactObject(v, names[:]...); !ok {
		return ErrStorageIdentity
	}
	if json.Unmarshal(raw, dst) != nil {
		return ErrStorageIdentity
	}
	return nil
}

func (s *State) readIdentity() (identityDoc, error) {
	var id identityDoc
	path := s.identityPath()
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return id, ErrMissing
	}
	if err != nil {
		return id, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || !privateMode(fi, 0o600) {
		return id, ErrStorageIdentity
	}
	raw, err := readBounded(path, maxCheckpointBytes)
	if err != nil {
		return id, err
	}
	if decodeIdentity(raw, &id) != nil || id.V != 1 || id.Kind != s.cfg.Kind ||
		!storeIDRe.MatchString(id.StoreID) || ids.ValidateUUIDv7(id.StoreID) != nil {
		return id, ErrStorageIdentity
	}
	return id, nil
}

func readBounded(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func signCheckpoint(priv ed25519.PrivateKey, u unsignedCheckpoint) ([]byte, error) {
	msg, err := jcs.Marshal(u)
	if err != nil {
		return nil, err
	}
	return json.Marshal(checkpoint{u, base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))})
}

func validHead(h Head) bool {
	return h.Revision <= maxValue && h.Count <= maxValue && digestRe.MatchString(h.Digest)
}

// Init explicitly creates recovery state for a new or migrated store. It
// refuses to overwrite an existing identity marker or checkpoint: after
// unexpected loss the operator must reconcile instead of silently re-creating
// state over whatever remains.
func Init(cfg Config, h Head) (*State, error) {
	cfg, err := prepare(cfg)
	if err != nil {
		return nil, err
	}
	if !validHead(h) || h.Revision > maxValue {
		return nil, ErrInvalid
	}
	s := &State{cfg: cfg}
	// Refuse an existing marker or checkpoint before creating anything.
	if _, err := os.Lstat(cfg.CheckpointPath); err == nil {
		return nil, os.ErrExist
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if _, err := os.Lstat(s.identityPath()); err == nil {
		return nil, ErrCheckpoint
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(cfg.CheckpointPath), 0o700); err != nil {
		return nil, err
	}
	if err := s.checkLocation(true); err != nil {
		return nil, err
	}
	storeID := ids.UUIDv7()
	u := unsignedCheckpoint{
		V: 1, Kind: cfg.Kind, StoreID: storeID, Revision: h.Revision, Count: h.Count,
		Digest: h.Digest, KeyID: identity.Fingerprint(cfg.PrivateKey.Public().(ed25519.PublicKey)),
	}
	raw, err := signCheckpoint(cfg.PrivateKey, u)
	if err != nil {
		return nil, err
	}
	if _, err := fsutil.CreateFileExclusive(cfg.CheckpointPath, raw, 0o600); err != nil {
		return nil, err
	}
	idRaw, err := json.Marshal(identityDoc{V: 1, Kind: cfg.Kind, StoreID: storeID})
	if err != nil {
		_ = os.Remove(cfg.CheckpointPath)
		return nil, err
	}
	if _, err := fsutil.CreateFileExclusive(s.identityPath(), idRaw, 0o600); err != nil {
		_ = os.Remove(cfg.CheckpointPath)
		return nil, err
	}
	if _, err := fsutil.SyncDir(cfg.Dir); err != nil && !errors.Is(err, fsutil.ErrDirSyncUnsupported) {
		return nil, err
	}
	// Re-read what was persisted so the accepted checkpoint is exact.
	cp, err := s.readCheckpoint()
	if err != nil {
		return nil, err
	}
	id, err := s.readIdentity()
	if err != nil {
		return nil, err
	}
	if cp.StoreID != id.StoreID || cp.Kind != id.Kind || cp.Revision != h.Revision || cp.Count != h.Count || cp.Digest != h.Digest {
		return nil, ErrCheckpoint
	}
	s.cp = cp
	return s, nil
}

func mustMarshal(u unsignedCheckpoint) []byte {
	b, err := jcs.Marshal(u)
	if err != nil {
		panic(err)
	}
	return b
}

// Open validates an existing identity marker and signed checkpoint without
// creating any missing store or recovery file.
func Open(cfg Config) (*State, error) {
	cfg, err := prepare(cfg)
	if err != nil {
		return nil, err
	}
	s := &State{cfg: cfg}
	if fi, err := os.Lstat(cfg.Dir); err != nil {
		if os.IsNotExist(err) {
			return nil, ErrMissing
		}
		return nil, err
	} else if !fi.IsDir() {
		return nil, ErrInvalid
	}
	if _, err := os.Lstat(cfg.CheckpointPath); err != nil {
		if os.IsNotExist(err) {
			return nil, ErrMissing
		}
		return nil, err
	}
	cp, err := s.readCheckpoint()
	if err != nil {
		return nil, err
	}
	id, err := s.readIdentity()
	if err != nil {
		return nil, err
	}
	if id.Kind != cp.Kind || id.StoreID != cp.StoreID {
		return nil, ErrStorageIdentity
	}
	s.cp = cp
	return s, nil
}

// Head returns the accepted checkpoint state.
func (s *State) Head() Head {
	return Head{Revision: s.cp.Revision, Count: s.cp.Count, Digest: s.cp.Digest}
}

// StoreID returns the expected storage identity.
func (s *State) StoreID() string { return s.cp.StoreID }

// FreshCheckpoint re-reads and validates the on-disk checkpoint and identity.
func (s *State) FreshCheckpoint() (Checkpoint, error) {
	cp, err := s.readCheckpoint()
	if err != nil {
		return Checkpoint{}, err
	}
	id, err := s.readIdentity()
	if err != nil {
		return Checkpoint{}, err
	}
	if id.Kind != cp.Kind || id.StoreID != cp.StoreID {
		return Checkpoint{}, ErrStorageIdentity
	}
	return checkpointOf(cp), nil
}

// Checkpoint is the validated public view of a recovery checkpoint.
type Checkpoint struct {
	Kind     string
	StoreID  string
	Revision uint64
	Count    uint64
	Digest   string
}

func checkpointOf(cp checkpoint) Checkpoint {
	return Checkpoint{Kind: cp.Kind, StoreID: cp.StoreID, Revision: cp.Revision, Count: cp.Count, Digest: cp.Digest}
}

// VerifyHandle proves the on-disk checkpoint is still the one this handle
// accepted. A lower revision is a rollback; any other difference is a stale or
// changed checkpoint.
func (s *State) VerifyHandle() error {
	fresh, err := s.FreshCheckpoint()
	if err != nil {
		return err
	}
	current := checkpointOf(s.cp)
	if fresh.Revision < current.Revision {
		return ErrStorageRollback
	}
	if fresh != current {
		return ErrCheckpoint
	}
	return nil
}

// CheckHead compares a store state with the accepted checkpoint. It returns
// ahead=true only when the store is strictly newer, which the caller may heal
// after authenticating that newer state.
func (s *State) CheckHead(h Head) (ahead bool, err error) {
	if !validHead(h) {
		return false, ErrInvalid
	}
	cur := s.Head()
	if h.Revision < cur.Revision {
		return false, ErrStorageRollback
	}
	if h.Revision == cur.Revision {
		if h.Count != cur.Count || h.Digest != cur.Digest {
			return false, ErrCorrupt
		}
		return false, nil
	}
	return true, nil
}

// Advance publishes h as the new checkpoint. h must be strictly newer than the
// accepted checkpoint. If the write fails after the new checkpoint became
// visible, the handle accepts it so a retry does not mistake it for a stale
// checkpoint.
func (s *State) Advance(h Head) error {
	if !validHead(h) {
		return ErrInvalid
	}
	cur := s.Head()
	if h.Revision < cur.Revision {
		return ErrStorageRollback
	}
	if h.Revision == cur.Revision {
		if h.Count != cur.Count || h.Digest != cur.Digest {
			return ErrCorrupt
		}
		return s.Sync()
	}
	if err := s.VerifyHandle(); err != nil {
		return err
	}
	u := unsignedCheckpoint{
		V: 1, Kind: s.cp.Kind, StoreID: s.cp.StoreID, Revision: h.Revision, Count: h.Count,
		Digest: h.Digest, KeyID: s.cp.KeyID,
	}
	raw, err := signCheckpoint(s.cfg.PrivateKey, u)
	if err != nil {
		return err
	}
	if err := s.checkLocation(false); err != nil {
		return err
	}
	if _, err := fsutil.WriteFileAtomic(s.cfg.CheckpointPath, raw, 0o600); err != nil {
		if fresh, rerr := s.readCheckpoint(); rerr == nil && checkpointOf(fresh) == checkpointOf(checkpoint{u, ""}) {
			s.cp = fresh
		}
		return err
	}
	s.cp = checkpoint{u, base64.StdEncoding.EncodeToString(ed25519.Sign(s.cfg.PrivateKey, mustMarshal(u)))}
	fresh, err := s.readCheckpoint()
	if err != nil {
		return err
	}
	s.cp = fresh
	return nil
}

// Sync settles the checkpoint directory after validating the checkpoint path.
func (s *State) Sync() error {
	if err := s.checkLocation(false); err != nil {
		return err
	}
	_, err := fsutil.SyncDir(filepath.Dir(s.cfg.CheckpointPath))
	if errors.Is(err, fsutil.ErrDirSyncUnsupported) {
		return nil
	}
	return err
}

// ValidDigest reports whether s is a canonical sha256 digest.
func ValidDigest(s string) bool { return digestRe.MatchString(s) }

// ValidKeyID reports whether s is a canonical key identifier.
func ValidKeyID(s string) bool { return keyIDRe.MatchString(s) }
