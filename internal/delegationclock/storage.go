package delegationclock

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
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

type floorRecord struct {
	V       int    `json:"v"`
	Seq     uint64 `json:"seq"`
	Floor   string `json:"floor"`
	Pending bool   `json:"pending"`
}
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

var digestPattern = regexp.MustCompile("^sha256:[0-9a-f]{64}$")

// faultAfterPreviousPublication is a test seam for a crash after .previous is
// durable and before the new floor is published. Nothing in production
// installs it.
var faultAfterPreviousPublication func() error

func digest(raw []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) }

func strict(raw []byte, dst any, names ...string) bool {
	v, err := jcs.Decode(raw)
	obj, ok := v.(map[string]any)
	if err != nil || !ok || len(obj) != len(names) {
		return false
	}
	for _, k := range names {
		if obj[k] == nil {
			return false
		}
	}
	return json.Unmarshal(raw, dst) == nil
}
func parseFloor(raw []byte) (uint64, time.Time, bool, error) {
	var f floorRecord
	if !strict(raw, &f, "v", "seq", "floor", "pending") || f.V != 1 || (f.Seq == 0 && f.Pending) {
		return 0, time.Time{}, false, ErrCorrupt
	}
	t, err := ids.Parse(f.Floor)
	epoch := time.Unix(0, 0)
	if err != nil || ids.Format(t) != f.Floor || t.Before(epoch) || (f.Seq == 0 && !t.Equal(epoch)) {
		return 0, time.Time{}, false, ErrCorrupt
	}
	return f.Seq, t, f.Pending, nil
}

func (m *Monitor) verify(raw []byte) (checkpoint, error) {
	var cp checkpoint
	pub := m.priv.Public().(ed25519.PublicKey)
	if !strict(raw, &cp, "v", "seq", "digest", "key_id", "sig") || cp.V != 1 || cp.KeyID != identity.Fingerprint(pub) || !digestPattern.MatchString(cp.Digest) {
		return cp, ErrCheckpoint
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(cp.Sig)
	if err != nil || base64.StdEncoding.EncodeToString(sig) != cp.Sig {
		return cp, ErrCheckpoint
	}
	msg, err := jcs.Marshal(cp.unsignedCheckpoint)
	if err != nil || !ed25519.Verify(pub, msg, sig) {
		return cp, ErrCheckpoint
	}
	return cp, nil
}

func (m *Monitor) sign(seq uint64, raw []byte) ([]byte, error) {
	u := unsignedCheckpoint{1, seq, digest(raw), identity.Fingerprint(m.priv.Public().(ed25519.PublicKey))}
	msg, err := jcs.Marshal(u)
	if err != nil {
		return nil, err
	}
	return json.Marshal(checkpoint{u, base64.StdEncoding.EncodeToString(ed25519.Sign(m.priv, msg))})
}

func read(path string, kind error) ([]byte, error) {
	if err := checkMode(path, false); err != nil {
		return nil, fmt.Errorf("%w: %w", kind, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const limit = 4096
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > limit {
		return nil, kind
	}
	return raw, nil
}

// Create reserves floorPath and its .lock and .previous siblings.
// Protect the checkpoint directory and
// signing key independently. After a publication error retry Create if no
// checkpoint remains, otherwise Open. Never initialize over missing live data.
func Create(floorPath, checkpointPath string, priv ed25519.PrivateKey) (*Monitor, error) {
	return start(floorPath, checkpointPath, priv, true)
}

// Open requires both files. A failed update may have published a rename even
// when directory sync failed. Reopen to settle it before trusting new samples.
// A failed jump publication can leave both files unchanged. The first valid
// sample after Open establishes an origin and returns ErrClockJump. Trust
// requires a consistent sample with strictly advancing monotonic time.
func Open(floorPath, checkpointPath string, priv ed25519.PrivateKey) (*Monitor, error) {
	return start(floorPath, checkpointPath, priv, false)
}
func start(path, cp string, priv ed25519.PrivateKey, create bool) (*Monitor, error) {
	if len(priv) != ed25519.PrivateKeySize || !bytes.Equal(priv, ed25519.NewKeyFromSeed(priv.Seed())) {
		return nil, ErrInvalid
	}
	path, err := canonical(path)
	if err != nil {
		return nil, err
	}
	cp, err = canonical(cp)
	if err != nil {
		return nil, err
	}
	m := &Monitor{path: path, cpPath: cp, priv: bytes.Clone(priv)}
	for _, name := range []string{path, cp} {
		_, err = os.Lstat(name)
		if create && err == nil {
			return nil, os.ErrExist
		}
		if !create && os.IsNotExist(err) {
			return nil, ErrMissing
		}
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	unlock, err := m.lock(create)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if create {
		err = m.init()
	} else {
		err = m.load()
	}
	if err != nil {
		return nil, err
	}
	m.seen = m.floor
	if !create {
		// The persisted millisecond may have contained a later accepted instant.
		m.warmup = true
		m.seen = m.floor.Add(time.Millisecond)
	}
	return m, nil
}

func (m *Monitor) init() error {
	if _, err := os.Lstat(m.path + ".previous"); err == nil {
		return os.ErrExist
	} else if !os.IsNotExist(err) {
		return err
	}
	m.floor = time.Unix(0, 0).UTC()
	var err error
	m.raw, err = json.Marshal(floorRecord{1, 0, ids.Format(m.floor), false})
	if err != nil {
		return err
	}
	m.checkpoint, err = m.sign(0, m.raw)
	if err != nil {
		return err
	}
	_, err = fsutil.CreateFileExclusive(m.path, m.raw, 0600)
	if errors.Is(err, os.ErrExist) {
		return err
	}
	if err == nil {
		_, err = fsutil.CreateFileExclusive(m.cpPath, m.checkpoint, 0600)
	}
	if err != nil {
		// A failed directory sync can leave either exclusive link visible.
		if _, stat := os.Lstat(m.cpPath); os.IsNotExist(stat) || errors.Is(err, os.ErrExist) {
			if remove := os.Remove(m.path); remove == nil {
				_, _ = fsutil.SyncDir(filepath.Dir(m.path))
			}
		}
		return err
	}
	return nil
}

func (m *Monitor) load() error {
	var err error
	m.checkpoint, err = read(m.cpPath, ErrCheckpoint)
	if err != nil {
		return err
	}
	cp, err := m.verify(m.checkpoint)
	if err != nil {
		return err
	}
	m.raw, err = read(m.path, ErrCorrupt)
	if err != nil {
		return err
	}
	m.seq, m.floor, m.pending, err = parseFloor(m.raw)
	if err != nil {
		return err
	}
	if m.seq < cp.Seq {
		return ErrStorageRollback
	}
	if _, err = fsutil.SyncDir(filepath.Dir(m.path)); err != nil {
		return err
	}
	if m.seq == cp.Seq {
		if digest(m.raw) != cp.Digest {
			return ErrCorrupt
		}
		_, err = fsutil.SyncDir(filepath.Dir(m.cpPath))
		return err
	}
	// Only one write can be outstanding. The .previous file holds floor bytes
	// whose digest is authenticated through the signed checkpoint or a signed
	// pending locator; the .previous file itself is not independently signed.
	// Allow a flag transition at an unchanged floor.
	if m.seq != cp.Seq+1 {
		return ErrCorrupt
	}
	var prev []byte
	if cp.Seq == 0 {
		// Genesis has fixed bytes and needs no recovery copy.
		prev, err = json.Marshal(floorRecord{1, 0, ids.Format(time.Unix(0, 0)), false})
	} else {
		prev, err = read(m.path+".previous", ErrCorrupt)
	}
	if err != nil {
		return err
	}
	seq, old, oldPending, err := parseFloor(prev)
	if err != nil || seq != cp.Seq || digest(prev) != cp.Digest || m.floor.Before(old) || (m.floor.Equal(old) && oldPending == m.pending) {
		return ErrCorrupt
	}
	// An unsigned successor cannot prove recovery. Require fresh evidence
	// if publication stopped before the clearing checkpoint was written.
	if oldPending && !m.pending {
		if m.floor.Equal(old) {
			// Restore the authenticated record when only the flag changed.
			m.seq, m.pending, m.raw = seq, true, prev
			if _, err = fsutil.WriteFileAtomic(m.path, prev, 0600); err != nil {
				return err
			}
			_, err = fsutil.SyncDir(filepath.Dir(m.cpPath))
			return err
		}
		m.pending = true
		m.raw, err = json.Marshal(floorRecord{1, m.seq, ids.Format(m.floor), true})
		if err != nil {
			return err
		}
		if _, err = fsutil.WriteFileAtomic(m.path, m.raw, 0600); err != nil {
			return err
		}
	}
	m.checkpoint, err = m.sign(m.seq, m.raw)
	if err != nil {
		return err
	}
	_, err = fsutil.WriteFileAtomic(m.cpPath, m.checkpoint, 0600)
	return err
}

func (m *Monitor) checkedLock() (func(), error) {
	unlock, err := m.lock(false)
	if err != nil {
		return nil, err
	}
	for _, file := range []struct {
		path string
		want []byte
		kind error
	}{
		{m.path, m.raw, ErrCorrupt}, {m.cpPath, m.checkpoint, ErrCheckpoint},
	} {
		raw, err := read(file.path, file.kind)
		if err != nil || !bytes.Equal(raw, file.want) {
			unlock()
			return nil, errors.Join(file.kind, err)
		}
	}
	return unlock, nil
}

func (m *Monitor) advance(t time.Time, pending bool) error {
	seq := m.seq + 1
	raw, err := json.Marshal(floorRecord{1, seq, ids.Format(t), pending})
	if err != nil {
		return err
	}
	cp, err := m.sign(seq, raw)
	if err != nil {
		return err
	}
	if m.seq != 0 {
		// Publish .previous before the new floor. These are floor bytes whose
		// digest is authenticated through the signed checkpoint or a signed
		// pending locator, not independently signed; a crash here leaves
		// checkpoint=floor=N with .previous=N.
		if _, err = fsutil.WriteFileAtomic(m.path+".previous", m.raw, 0600); err != nil {
			return err
		}
		if faultAfterPreviousPublication != nil {
			if err = faultAfterPreviousPublication(); err != nil {
				return err
			}
		}
	}
	if _, err = fsutil.WriteFileAtomic(m.path, raw, 0600); err != nil {
		return err
	}
	if _, err = fsutil.WriteFileAtomic(m.cpPath, cp, 0600); err != nil {
		return err
	}
	m.pending = pending
	m.seq, m.floor, m.raw, m.checkpoint = seq, t, raw, cp
	return nil
}
