// Package auth signs and verifies the A2A-Auth header carried by every peer
// request and response (SPEC 3): node, key, ts, nonce, body hash, target node
// and an Ed25519 signature. Responses also bind the request nonce.
package auth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"a2a/internal/fsutil"
	"a2a/internal/identity"
	"a2a/internal/ids"
)

// HeaderName is the HTTP header that carries the signature.
const HeaderName = "A2A-Auth"

// Tolerances (SPEC 3).
const (
	Skew       = 15 * time.Minute
	NonceKeep  = 30 * time.Minute
	kindReq    = "req"
	kindResp   = "resp"
	sigContext = "a2a-auth-v1"
)

// Fields is a parsed A2A-Auth header.
type Fields struct {
	Node, Key, TS, Nonce, Body, Target, Req, Sig string
}

func bodyHash(b []byte) string {
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}

func signingString(kind, method, path string, f *Fields) []byte {
	return []byte(strings.Join([]string{sigContext, kind, method, path, f.Node, f.Key, f.TS,
		f.Nonce, f.Body, f.Target, f.Req}, "\n"))
}

func (f *Fields) String() string {
	s := fmt.Sprintf("node=%s; key=%s; ts=%s; nonce=%s; body=%s; target=%s", f.Node, f.Key, f.TS, f.Nonce, f.Body, f.Target)
	if f.Req != "" {
		s += "; req=" + f.Req
	}
	return s + "; sig=" + f.Sig
}

// Parse decodes a header value.
func Parse(h string) (*Fields, error) {
	f := &Fields{}
	for _, part := range strings.Split(h, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch k {
		case "node":
			f.Node = v
		case "key":
			f.Key = v
		case "ts":
			f.TS = v
		case "nonce":
			f.Nonce = v
		case "body":
			f.Body = v
		case "target":
			f.Target = v
		case "req":
			f.Req = v
		case "sig":
			f.Sig = v
		}
	}
	if f.Node == "" || f.Key == "" || f.TS == "" || f.Nonce == "" || f.Body == "" || f.Target == "" || f.Sig == "" {
		return nil, errors.New("A2A-Auth: missing field")
	}
	return f, nil
}

func sign(k *identity.Keys, kind, method, path string, body []byte, target, req string) *Fields {
	f := &Fields{Node: k.NodeID, Key: identity.SignKeyString(k.Sign.Public().(ed25519.PublicKey)),
		TS: ids.Now(), Nonce: ids.Random(16), Body: bodyHash(body), Target: target, Req: req}
	f.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(k.Sign, signingString(kind, method, path, f)))
	return f
}

// SignRequest returns the header for a request to target, and its nonce.
func SignRequest(k *identity.Keys, method, path string, body []byte, target string) (string, string) {
	f := sign(k, kindReq, method, path, body, target, "")
	return f.String(), f.Nonce
}

// SignResponse returns the header for a response to requester, binding reqNonce.
func SignResponse(k *identity.Keys, method, path string, body []byte, requester, reqNonce string) string {
	return sign(k, kindResp, method, path, body, requester, reqNonce).String()
}

// KeyLookup returns the roster signing key string for a node.
type KeyLookup func(node string) (string, bool)

// Verifier checks request headers and remembers nonces.
type Verifier struct {
	Self      string
	mu        sync.Mutex
	nonces    map[string]time.Time // node/nonce -> first accepted; a cache of the records on disk
	now       func() time.Time     // the clock nonces are recorded with; tests may replace it
	dir       string               // where nonce records live; "" for a memory-only verifier
	lastPrune time.Time
}

// errReplay is the refusal for a nonce that was already used.
var errReplay = errors.New("A2A-Auth: nonce replayed")

// pruneEvery is how often expired nonces are dropped, in memory and on disk.
const pruneEvery = NonceKeep / 2

// NewVerifier returns a verifier for requests addressed to self that remembers
// nonces in memory only: its replay protection ends with the process. It is
// for tests and tools; the daemon uses NewDurableVerifier.
func NewVerifier(self string) *Verifier {
	return &Verifier{Self: self, nonces: map[string]time.Time{}, now: time.Now}
}

// NewDurableVerifier returns a verifier for requests addressed to self that
// records every accepted nonce under dir, one file per nonce, before it lets
// the request through, and loads those records here, so a nonce accepted by an
// earlier process is still refused after a restart. Expired records are
// removed. Several verifiers (processes) may share one dir: a nonce is
// accepted by exactly one of them.
func NewDurableVerifier(self, dir string) (*Verifier, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	v := &Verifier{Self: self, nonces: map[string]time.Time{}, now: time.Now, dir: dir}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.pruneLocked(v.now(), true); err != nil {
		return nil, err
	}
	return v, nil
}

// stillSeen is the one rule for how long a nonce counts as used: a nonce first
// accepted at t is refused until NonceKeep after t. The comparison is against
// t + NonceKeep, not against the time elapsed since t, on purpose: if the wall
// clock moves back so that t lies in the future, the nonce still counts as
// used, and it keeps counting until the clock passes t + NonceKeep again. A
// clock step back can only make a nonce last longer, never let it expire early.
func stillSeen(t, now time.Time) bool { return now.Before(t.Add(NonceKeep)) }

// nonceRecord is what is kept on disk for one accepted nonce.
type nonceRecord struct {
	Node  string    `json:"node"`
	Nonce string    `json:"nonce"`
	At    time.Time `json:"at"`
}

// recordPath is the file for one (node, nonce): a hash, so neither value has
// to be a safe file name.
func (v *Verifier) recordPath(node, nonce string) string {
	h := sha256.Sum256([]byte(node + "\n" + nonce))
	return filepath.Join(v.dir, hex.EncodeToString(h[:])+".nonce")
}

func readRecord(path string) (nonceRecord, error) {
	var r nonceRecord
	b, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(b, &r); err != nil || r.Node == "" || r.Nonce == "" || r.At.IsZero() {
		return r, fmt.Errorf("nonce record %s is unreadable", filepath.Base(path))
	}
	return r, nil
}

// Seen reports whether the nonce from node counts as already used, by this
// verifier or by any process recording into the same directory.
func (v *Verifier) Seen(node, nonce string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.seenLocked(node, nonce, v.now())
}

func (v *Verifier) seenLocked(node, nonce string, now time.Time) bool {
	if t, ok := v.nonces[node+"/"+nonce]; ok && stillSeen(t, now) {
		return true
	}
	if v.dir == "" {
		return false
	}
	r, err := readRecord(v.recordPath(node, nonce))
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	// An unreadable record counts as seen: refusing is the safe answer.
	return err != nil || stillSeen(r.At, now)
}

// recordLocked writes the durable record for (node, nonce), first accepted at
// now. It returns errReplay if the nonce is already recorded and still in its
// keep window (by an earlier process, or by another process sharing the
// directory), and any other error if the record could not be made durable;
// either way the request must be refused.
func (v *Verifier) recordLocked(node, nonce string, now time.Time) error {
	path := v.recordPath(node, nonce)
	data, err := json.Marshal(nonceRecord{Node: node, Nonce: nonce, At: now})
	if err != nil {
		return err
	}
	for attempt := 0; attempt < 2; attempt++ {
		err := fsutil.CreateFileExclusive(path, data, 0o600)
		if err == nil {
			return nil
		}
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("A2A-Auth: the nonce could not be recorded, so the request is refused: %w", err)
		}
		r, rerr := readRecord(path)
		if rerr != nil || stillSeen(r.At, now) {
			if rerr == nil {
				v.nonces[node+"/"+nonce] = r.At
			}
			return errReplay
		}
		// The record has expired: replace it, once. If another process
		// records the nonce in between, the second attempt sees its record.
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("A2A-Auth: an expired nonce record could not be removed: %w", err)
		}
	}
	return errReplay
}

// pruneLocked drops expired nonces from memory and, for a durable verifier,
// from disk, at most every pruneEvery unless forced or the cache is large. A
// forced prune (at construction) also loads every live record into memory.
// Unreadable records and leftover temporary files are removed only once they
// are older than NonceKeep and a minute, by their file times, so a record or a
// temporary file another process is still writing is never taken.
func (v *Verifier) pruneLocked(now time.Time, force bool) error {
	if !force && len(v.nonces) <= 4096 && now.Sub(v.lastPrune) < pruneEvery {
		return nil
	}
	v.lastPrune = now
	for k, t := range v.nonces {
		if !stillSeen(t, now) {
			delete(v.nonces, k)
		}
	}
	if v.dir == "" {
		return nil
	}
	entries, err := os.ReadDir(v.dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		path := filepath.Join(v.dir, e.Name())
		if strings.HasPrefix(e.Name(), ".tmp-") {
			if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > time.Minute {
				os.Remove(path)
			}
			continue
		}
		r, err := readRecord(path)
		if err != nil {
			if info, ierr := e.Info(); ierr == nil && now.Sub(info.ModTime()) > NonceKeep+time.Minute {
				os.Remove(path)
			}
			continue
		}
		if !stillSeen(r.At, now) {
			os.Remove(path)
			continue
		}
		if force {
			v.nonces[r.Node+"/"+r.Nonce] = r.At
		}
	}
	return nil
}

func check(f *Fields, kind, method, path string, body []byte, lookup KeyLookup) error {
	want, ok := lookup(f.Node)
	if !ok {
		return fmt.Errorf("A2A-Auth: node %q not in roster", f.Node)
	}
	if want != f.Key {
		return fmt.Errorf("A2A-Auth: key for %q does not match roster", f.Node)
	}
	ts, err := ids.Parse(f.TS)
	if err != nil {
		return errors.New("A2A-Auth: bad ts")
	}
	if d := time.Since(ts); d > Skew || d < -Skew {
		return fmt.Errorf("A2A-Auth: ts outside 15 min tolerance (%s)", d.Round(time.Second))
	}
	if f.Body != bodyHash(body) {
		return errors.New("A2A-Auth: body hash mismatch")
	}
	pub, err := identity.ParseSignKey(f.Key)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(f.Sig)
	if err != nil || !ed25519.Verify(pub, signingString(kind, method, path, f), sig) {
		return errors.New("A2A-Auth: signature does not verify")
	}
	return nil
}

// VerifyRequest authenticates an incoming request and returns the peer node.
func (v *Verifier) VerifyRequest(h, method, path string, body []byte, lookup KeyLookup) (*Fields, error) {
	f, err := Parse(h)
	if err != nil {
		return nil, err
	}
	if f.Target != v.Self {
		return nil, fmt.Errorf("A2A-Auth: request targets %q, not %q", f.Target, v.Self)
	}
	if err := check(f, kindReq, method, path, body, lookup); err != nil {
		return nil, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	key := f.Node + "/" + f.Nonce
	if t, seen := v.nonces[key]; seen && stillSeen(t, now) {
		return nil, errReplay
	}
	// A durable verifier records the nonce before the request is let
	// through, so no handler ever runs for a nonce a restart would forget.
	// If the record cannot be written, the request is refused.
	if v.dir != "" {
		if err := v.recordLocked(f.Node, f.Nonce, now); err != nil {
			return nil, err
		}
	}
	v.nonces[key] = now
	_ = v.pruneLocked(now, false) // best effort: a failed prune leaves extra, still-correct records
	return f, nil
}

// VerifyResponse authenticates a response from expectNode to self.
func VerifyResponse(h, method, path string, body []byte, self, expectNode, reqNonce string, lookup KeyLookup) error {
	f, err := Parse(h)
	if err != nil {
		return err
	}
	if f.Node != expectNode || f.Target != self || f.Req != reqNonce {
		return errors.New("A2A-Auth: response not bound to this request")
	}
	return check(f, kindResp, method, path, body, lookup)
}
