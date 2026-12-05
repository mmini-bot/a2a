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

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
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

// Fields is a parsed A2A-Auth header. Sel is the request's selector string
// (the values that change what the server does but are not in the path: a
// blob range, a session id, a resume offset), bound into the signature. It is
// empty for requests that have none.
type Fields struct {
	Node, Key, TS, Nonce, Body, Target, Req, Sel, Sig string
}

func bodyHash(b []byte) string {
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}

func signingString(kind, method, path string, f *Fields) []byte {
	return []byte(strings.Join([]string{sigContext, kind, method, path, f.Node, f.Key, f.TS,
		f.Nonce, f.Body, f.Target, f.Req, f.Sel}, "\n"))
}

// Selector builds the signed selector string from ordered name/value pairs:
// Selector("session", sid, "range", "bytes=0-"). The values are joined with
// "|", which none of the values a request carries (hex ids, decimal offsets,
// the one Range form this protocol sends) can contain. A request that has no
// selectors uses the empty string.
func Selector(kv ...string) string {
	if len(kv)%2 != 0 {
		panic("auth.Selector: odd number of arguments")
	}
	var b strings.Builder
	for i := 0; i < len(kv); i += 2 {
		if i > 0 {
			b.WriteByte('|')
		}
		b.WriteString(kv[i])
		b.WriteByte('=')
		b.WriteString(kv[i+1])
	}
	return b.String()
}

func (f *Fields) String() string {
	s := fmt.Sprintf("node=%s; key=%s; ts=%s; nonce=%s; body=%s; target=%s", f.Node, f.Key, f.TS, f.Nonce, f.Body, f.Target)
	if f.Req != "" {
		s += "; req=" + f.Req
	}
	if f.Sel != "" {
		s += "; sel=" + f.Sel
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
		case "sel":
			f.Sel = v
		case "sig":
			f.Sig = v
		}
	}
	if f.Node == "" || f.Key == "" || f.TS == "" || f.Nonce == "" || f.Body == "" || f.Target == "" || f.Sig == "" {
		return nil, errors.New("A2A-Auth: missing field")
	}
	return f, nil
}

func sign(k *identity.Keys, kind, method, path string, body []byte, target, req, sel string) *Fields {
	f := &Fields{Node: k.NodeID, Key: identity.SignKeyString(k.Sign.Public().(ed25519.PublicKey)),
		TS: ids.Now(), Nonce: ids.Random(16), Body: bodyHash(body), Target: target, Req: req, Sel: sel}
	f.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(k.Sign, signingString(kind, method, path, f)))
	return f
}

// SignRequest returns the header for a request to target that carries no
// selectors, and its nonce.
func SignRequest(k *identity.Keys, method, path string, body []byte, target string) (string, string) {
	f := sign(k, kindReq, method, path, body, target, "", "")
	return f.String(), f.Nonce
}

// SignRequestSelector returns the header for a request to target whose
// selector string (see Selector) is part of the signed material, and its
// nonce. A request whose selectors change what the server does - a blob GET's
// range and session, a blob PUT's session and offset - MUST use this form, so
// that a captured request cannot be re-pointed at other bytes.
func SignRequestSelector(k *identity.Keys, method, path, sel string, body []byte, target string) (string, string) {
	f := sign(k, kindReq, method, path, body, target, "", sel)
	return f.String(), f.Nonce
}

// SignResponse returns the header for a response to requester, binding reqNonce.
func SignResponse(k *identity.Keys, method, path string, body []byte, requester, reqNonce string) string {
	return sign(k, kindResp, method, path, body, requester, reqNonce, "").String()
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
	// floor is the highest time this verifier has observed. It never moves
	// back: a clock step forward raises it and is remembered, so a later step
	// back cannot make a purged nonce acceptable again (SPEC 3).
	floor      time.Time
	floorSaved time.Time // the value last written to the floor file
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
	if err := v.loadFloor(); err != nil {
		return nil, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.pruneLocked(v.now(), true); err != nil {
		return nil, err
	}
	return v, nil
}

// floorPath is the file holding the highest time this node has observed. It is
// next to the nonce directory, not in it, so pruning never has to tell the two
// apart. Losing it reopens the window a forward clock step had closed, so a
// read or write failure is an error, not a fresh start.
func floorPath(dir string) string { return dir + ".floor" }

func (v *Verifier) loadFloor() error {
	if v.dir == "" {
		return nil
	}
	b, err := os.ReadFile(floorPath(v.dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("A2A-Auth: the clock floor could not be read: %w", err)
	}
	t, err := ids.Parse(strings.TrimSpace(string(b)))
	if err != nil {
		return fmt.Errorf("A2A-Auth: the clock floor is unreadable: %w", err)
	}
	v.floor, v.floorSaved = t, t
	return nil
}

// tickLocked advances the floor to now (when now is later), persisting it at
// most once a minute, and returns the time verification must use: the later of
// the wall clock and the floor. Caller holds v.mu.
func (v *Verifier) tickLocked() (time.Time, error) {
	now := v.now()
	if now.After(v.floor) {
		v.floor = now
		if v.dir != "" && v.floor.Sub(v.floorSaved) >= time.Minute {
			if _, err := fsutil.WriteFileAtomic(floorPath(v.dir), []byte(ids.Format(v.floor)), 0o600); err != nil {
				return time.Time{}, fmt.Errorf("A2A-Auth: the clock floor could not be recorded, so the request is refused: %w", err)
			}
			v.floorSaved = v.floor
		}
	}
	return v.floor, nil
}

// effectiveNow is the time this verifier compares timestamps against, without
// advancing the floor (a query must not write).
func (v *Verifier) effectiveNow() time.Time {
	now := v.now()
	if now.Before(v.floor) {
		return v.floor
	}
	return now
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
	return v.seenLocked(node, nonce, v.effectiveNow())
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
		_, err := fsutil.CreateFileExclusive(path, data, 0o600)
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

func check(f *Fields, kind, method, path string, body []byte, lookup KeyLookup, now time.Time) error {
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
	if d := now.Sub(ts); d > Skew || d < -Skew {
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

// VerifyRequest authenticates an incoming request that carries no selectors
// and returns the peer node. A request that carries a selector is refused
// here: an endpoint that does not use one must not accept a signature that
// was made for a different set of values.
func (v *Verifier) VerifyRequest(h, method, path string, body []byte, lookup KeyLookup) (*Fields, error) {
	return v.VerifyRequestSelector(h, method, path, "", body, lookup)
}

// VerifyRequestSelector authenticates an incoming request and returns the peer
// node. sel is what the caller reads back from the request itself (the Range
// header, the session id, the offset query); the header must have signed
// exactly that string, so a captured request whose selectors were edited does
// not verify.
func (v *Verifier) VerifyRequestSelector(h, method, path, sel string, body []byte, lookup KeyLookup) (*Fields, error) {
	f, err := Parse(h)
	if err != nil {
		return nil, err
	}
	if f.Target != v.Self {
		return nil, fmt.Errorf("A2A-Auth: request targets %q, not %q", f.Target, v.Self)
	}
	if f.Sel != sel {
		return nil, errors.New("A2A-Auth: signed selector does not match the request")
	}
	// The floor moves on the local clock reading, whether or not this request
	// turns out to be acceptable, and the prune runs at the effective time:
	// records the floor has made unusable go now, so an attacker cannot keep
	// the clock back to keep them.
	v.mu.Lock()
	now, err := v.tickLocked()
	if err == nil {
		_ = v.pruneLocked(now, false) // best effort: a failed prune leaves extra, still-correct records
	}
	v.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if err := check(f, kindReq, method, path, body, lookup, now); err != nil {
		return nil, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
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
	return check(f, kindResp, method, path, body, lookup, time.Now())
}
