// Package enckeys keeps the encryption keys this node can still decrypt with,
// and resolves the key_id a queued ciphertext names (SPEC 5, review finding 20).
//
// A queued envelope is sealed to the receiver's X25519 key as it stood when the
// message was sealed, and the payload names that key (payload.rcpt_key). If the
// node rotates its key while messages are still queued, the old ciphertext is
// still addressed to the old key: the receiver must be able to open it, or the
// sender must be told, in so many words, that it cannot. Silently failing to
// decrypt is the one thing that must not happen.
//
// So the current key is not the whole story. A retired key is kept for the
// dedup window - the same 30 days an idempotency claim lives, because a queued
// message is inside that window by construction - and then dropped. A payload
// naming a key that is neither current nor retained is undeliverable.
package enckeys

import (
	"crypto/ecdh"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/secretfile"
	"github.com/mmini-bot/a2a/internal/store"
)

// Dir is where retained keys live, under the data directory.
const Dir = "state/enc-keys"

// KeyID is what a payload carries: the fingerprint of the public key.
func KeyID(pub *ecdh.PublicKey) string { return identity.Fingerprint(pub.Bytes()) }

// meta is the sidecar record next to one retained key file.
type meta struct {
	KeyID     string    `json:"key_id"`
	RetiredAt time.Time `json:"retired_at"`
}

type entry struct {
	key    *ecdh.PrivateKey
	keyID  string
	base   string // file name without the extension
	retire time.Time
}

// History is the current key plus the retained ones. It is safe for concurrent
// use: a resolve happens on every inbound envelope.
type History struct {
	dir       string
	mu        sync.RWMutex
	current   *ecdh.PrivateKey
	currentID string
	retained  map[string]*entry // key id -> entry
	problems  []string          // unreadable records, kept and reported, not deleted
	now       func() time.Time
	// remove deletes a file; it is a field so a test can make a removal fail
	// deterministically. Production always uses os.Remove.
	remove func(string) error
}

// Open loads the retained keys under <dataDir>/state/enc-keys and returns a
// history whose current key is current. An unreadable record is kept on disk
// and reported: dropping it would shorten the retention window without saying
// so, and refusing to start over one damaged file would take the node down for
// a retention problem that fail-closed handling already covers.
func Open(dataDir string, current *ecdh.PrivateKey) (*History, error) {
	dir := filepath.Join(dataDir, Dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	h := &History{dir: dir, current: current, retained: map[string]*entry{}, now: time.Now, remove: os.Remove}
	if current != nil {
		h.currentID = KeyID(current.PublicKey())
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		base := strings.TrimSuffix(name, ".json")
		ent, err := readEntry(dir, base)
		if err != nil {
			h.problems = append(h.problems, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		if h.currentID != "" && ent.keyID == h.currentID {
			// A record for the key that is current again: the current key is
			// the live one, and a retained copy of it cannot expire under it.
			continue
		}
		h.retained[ent.keyID] = ent
	}
	return h, nil
}

// Problems returns the records that could not be loaded. They stay on disk.
func (h *History) Problems() []string { return append([]string(nil), h.problems...) }

// CurrentID is the key id of the current key ("" when there is none).
func (h *History) CurrentID() string { return h.currentID }

// Resolve returns the private key a payload naming keyID was sealed to.
// retained reports that it is a retired key rather than the current one.
func (h *History) Resolve(keyID string) (key *ecdh.PrivateKey, retained, ok bool) {
	if keyID == "" {
		return nil, false, false
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	if keyID == h.currentID && h.current != nil {
		return h.current, false, true
	}
	if e, found := h.retained[keyID]; found {
		// Expiry is a fact about the key, not about when the pruner last ran:
		// a key past its retention window is refused whether or not Prune has
		// removed it yet.
		if !h.now().Before(e.retire.Add(store.DedupWindow)) {
			return nil, true, false
		}
		return e.key, true, true
	}
	return nil, false, false
}

// KeyState is what one key in the operator's view is: the one in use, or a
// retired key kept only so queued ciphertext can still be opened.
type KeyState string

const (
	KeyCurrent  = "current"
	KeyRetained = "retained"
)

// Retention is one key as an operator reads it: the key id a payload names,
// when it was retired, when it stops being usable (retirement plus the same 30
// days a dedupe claim lives), and whether the key file on disk actually opens.
// A record whose key file is missing or damaged is listed, not hidden: the
// operator must see the ciphertext it can no longer open.
type Retention struct {
	KeyID     string
	State     KeyState
	RetiredAt time.Time
	ExpiresAt time.Time
	Usable    bool
	Problem   string
}

// Inspect lists the keys this node can decrypt with - the current one and the
// retained ones - without creating or changing anything on disk. It is the
// operator's answer to "what can still open old ciphertext, and until when"
// (SPEC 5), where Open is the daemon's answer to "may I open this payload".
func Inspect(dataDir string, current *ecdh.PrivateKey) ([]Retention, error) {
	var out []Retention
	if current != nil {
		out = append(out, Retention{KeyID: KeyID(current.PublicKey()), State: KeyCurrent, Usable: true})
	}
	dir := filepath.Join(dataDir, Dir)
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	currentID := ""
	if current != nil {
		currentID = KeyID(current.PublicKey())
	}
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		base := strings.TrimSuffix(name, ".json")
		ent, err := readEntry(dir, base)
		if err != nil {
			// The record or its key file is unusable. Name it if the record
			// itself can still be read, so the operator knows which ciphertext
			// is at risk rather than seeing only a file name.
			id := base
			var m meta
			if b, rerr := os.ReadFile(filepath.Join(dir, base+".json")); rerr == nil && json.Unmarshal(b, &m) == nil && m.KeyID != "" {
				id = m.KeyID
			}
			out = append(out, Retention{KeyID: id, State: KeyRetained, Usable: false, Problem: err.Error()})
			continue
		}
		if currentID != "" && ent.keyID == currentID {
			continue
		}
		out = append(out, Retention{KeyID: ent.keyID, State: KeyRetained, RetiredAt: ent.retire,
			ExpiresAt: ent.retire.Add(store.DedupWindow), Usable: true})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].State != out[j].State {
			return out[i].State == KeyCurrent
		}
		return out[i].RetiredAt.Before(out[j].RetiredAt)
	})
	return out, nil
}

// Retained lists the retired keys this node can still open, oldest retirement
// first: the operator's view of what keeps old ciphertext readable.
func (h *History) Retained() []meta {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]meta, 0, len(h.retained))
	for _, e := range h.retained {
		out = append(out, meta{KeyID: e.keyID, RetiredAt: e.retire})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RetiredAt.Before(out[j].RetiredAt) })
	return out
}

// RetiredAt reports when the key named keyID was retired, and whether this
// history retains it at all. The start-up check bounds the window a roster may
// keep naming a key this node no longer holds as current by this time (SPEC 9):
// the rotation began when the key it names was retired.
func (h *History) RetiredAt(keyID string) (time.Time, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if e, found := h.retained[keyID]; found {
		return e.retire, true
	}
	return time.Time{}, false
}

// Retain adds a key to the history, retired at t, and writes it to disk before
// returning. It takes the same lock as Prune for the whole operation, so the
// two can never interleave: a concurrent prune either sees the new entry and
// keeps it (if it is still inside its window) or runs first and the retain adds
// it after. Retaining the current key is refused: the current key is live and a
// retained copy of it could be pruned out from under it.
func (h *History) Retain(key *ecdh.PrivateKey, t time.Time) error {
	if key == nil {
		return errors.New("enckeys: no key")
	}
	id := KeyID(key.PublicKey())
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	base := baseName(id)
	keyPath := filepath.Join(h.dir, base+".x25519")
	recPath := filepath.Join(h.dir, base+".json")

	h.mu.Lock()
	defer h.mu.Unlock()
	if id == h.currentID {
		return errors.New("enckeys: this is the current key; it needs no retained copy")
	}
	// The key file first, then the record: a record with no key file is caught
	// by readEntry and reported, and never resolves to a key that is not there.
	if _, err := secretfile.Write(keyPath,
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600, secretfile.Key); err != nil {
		return err
	}
	if _, err := fsutil.WriteJSONAtomic(recPath, meta{KeyID: id, RetiredAt: t}, 0o600); err != nil {
		// Do not leave a key file with no record behind.
		_ = h.remove(keyPath)
		return err
	}
	h.retained[id] = &entry{key: key, keyID: id, base: base, retire: t}
	return nil
}

// Prune drops retained keys whose retention ended: a key retired at t is kept
// until t + the dedup window. It returns the key ids it removed, so the caller
// can say so in the log rather than dropping them silently, and an error if any
// file could not be removed. The in-memory entry is deleted only after both
// files are gone: a removal that fails keeps the entry (and is reported) rather
// than leaving the inventory and the disk disagreeing.
func (h *History) Prune(now time.Time) (removed []string, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var errs []error
	for id, e := range h.retained {
		if now.Before(e.retire.Add(store.DedupWindow)) {
			continue
		}
		keyPath := filepath.Join(h.dir, e.base+".x25519")
		recPath := filepath.Join(h.dir, e.base+".json")
		// Remove the private key first: if the record is removed while the key
		// survives, the key stays on disk unaccounted for. This way a partial
		// failure never leaves a decryptable key off the inventory.
		if rerr := h.remove(keyPath); rerr != nil {
			errs = append(errs, fmt.Errorf("%s: key file: %w", id, rerr))
			continue
		}
		if rerr := h.remove(recPath); rerr != nil {
			errs = append(errs, fmt.Errorf("%s: record: %w", id, rerr))
			continue
		}
		delete(h.retained, id)
		removed = append(removed, id)
	}
	return removed, errors.Join(errs...)
}

// baseName is the file stem for a key id. The id is "sha256:<hex>"; a colon is
// not a legal file name character on Windows, so the stem is the hex alone and
// the id itself lives in the record.
func baseName(keyID string) string { return strings.TrimPrefix(keyID, "sha256:") }

func readEntry(dir, base string) (*entry, error) {
	var m meta
	b, err := os.ReadFile(filepath.Join(dir, base+".json"))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("unreadable record: %v", err)
	}
	if m.KeyID == "" || m.RetiredAt.IsZero() {
		return nil, errors.New("record has no key_id or no retired_at")
	}
	pb, err := os.ReadFile(filepath.Join(dir, base+".x25519"))
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(pb)
	if blk == nil {
		return nil, errors.New("key file is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("key file: %v", err)
	}
	ek, ok := k.(*ecdh.PrivateKey)
	if !ok || ek.Curve() != ecdh.X25519() {
		return nil, errors.New("key file is not an X25519 private key")
	}
	if got := KeyID(ek.PublicKey()); got != m.KeyID {
		return nil, fmt.Errorf("key file is %s but the record names %s", got, m.KeyID)
	}
	return &entry{key: ek, keyID: m.KeyID, base: base, retire: m.RetiredAt}, nil
}
