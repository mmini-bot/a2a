// Package credential issues scoped, expiring, revocable access credentials for
// an agent on another node. A credential is a document this node signs. It is
// not a vault grant and it does not spend, widen, or stand in for one: vault
// redemption keeps its own window, single-use ledger, and revocation marker.
package credential

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/recoverystate"
)

// MaxLifetime is the longest window a credential may cover.
const MaxLifetime = 7 * 24 * time.Hour

// TTL converts a whole number of seconds into a lifetime. The bound is
// applied to the seconds before they are scaled to a duration, so a huge
// count cannot overflow time.Duration.
func TTL(seconds int64) (time.Duration, error) {
	maxSeconds := int64(MaxLifetime / time.Second)
	if seconds < 1 || seconds > maxSeconds {
		return 0, fmt.Errorf("%w: ttl_seconds must be from 1 to %d", ErrInvalid, maxSeconds)
	}
	return time.Duration(seconds) * time.Second, nil
}

// DefaultLifetime is used when the issuer does not name a window.
const DefaultLifetime = time.Hour

// MaxScopes is how many scope strings one credential may carry.
const MaxScopes = 8

// Decision codes from Check. They are stable strings an operator can match.
const (
	CodeAllow        = "ok"
	CodeUnknown      = "unknown"
	CodeRevoked      = "revoked"
	CodeExpired      = "expired"
	CodeNotYet       = "not_yet_valid"
	CodeBadSignature = "bad_signature"
	CodeWrongSubject = "wrong_subject"
	CodeScopeDenied  = "scope_denied"
	CodeBadDocument  = "bad_document"
	// CodeUnavailable means revocation or the stored document could not be read.
	// Check refuses; it does not treat an unreadable marker as "not revoked".
	CodeUnavailable = "unavailable"
)

// Credential is the signed document. Scope names what the subject may be
// treated as allowed to do. It never names a vault grant.
type Credential struct {
	V            int      `json:"v"`
	ID           string   `json:"id"`
	Issuer       string   `json:"issuer"`
	SubjectNode  string   `json:"subject_node"`
	SubjectAgent string   `json:"subject_agent"`
	Scope        []string `json:"scope"`
	NotBefore    string   `json:"not_before"`
	NotAfter     string   `json:"not_after"`
	RosterSeq    uint64   `json:"roster_seq"`
	Sig          string   `json:"sig,omitempty"`
}

// Decision is the result of Check. VaultGrant is always false: a credential
// allow does not redeem or replace a vault grant.
type Decision struct {
	Allow      bool   `json:"allow"`
	Code       string `json:"code"`
	Detail     string `json:"detail,omitempty"`
	VaultGrant bool   `json:"vault_grant"`
}

// ErrInvalid is a document this issuer will not sign.
var ErrInvalid = errors.New("credential: invalid")

// Sign fills id, version, and signature and returns the signed JSON. The
// private key is the issuing node's key. Scope is sorted so two issues of the
// same set sign the same document aside from the id.
func Sign(c *Credential, priv ed25519.PrivateKey, now time.Time) ([]byte, error) {
	if c.Issuer == "" || c.SubjectNode == "" || c.SubjectAgent == "" {
		return nil, fmt.Errorf("%w: issuer, subject node, and subject agent are required", ErrInvalid)
	}
	if c.SubjectNode == c.Issuer {
		return nil, fmt.Errorf("%w: a credential is for another party's agent, not this node's own", ErrInvalid)
	}
	if c.RosterSeq == 0 {
		return nil, fmt.Errorf("%w: a credential must name the roster sequence it was issued under", ErrInvalid)
	}
	scopes, err := normalizeScopes(c.Scope)
	if err != nil {
		return nil, err
	}
	c.Scope = scopes
	if c.ID == "" {
		c.ID = ids.UUIDv7()
	}
	if !validID(c.ID) {
		return nil, fmt.Errorf("%w: id %q", ErrInvalid, c.ID)
	}
	if c.NotBefore == "" {
		c.NotBefore = ids.Format(now)
	}
	if c.NotAfter == "" {
		c.NotAfter = ids.Format(now.Add(DefaultLifetime))
	}
	nb, err := ids.Parse(c.NotBefore)
	if err != nil {
		return nil, fmt.Errorf("%w: not_before: %v", ErrInvalid, err)
	}
	na, err := ids.Parse(c.NotAfter)
	if err != nil {
		return nil, fmt.Errorf("%w: not_after: %v", ErrInvalid, err)
	}
	if !na.After(nb) || na.Sub(nb) > MaxLifetime {
		return nil, fmt.Errorf("%w: the window must be positive and at most %s", ErrInvalid, MaxLifetime)
	}
	c.V = 1
	c.Sig = ""
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	can, err := canonical(raw)
	if err != nil {
		return nil, err
	}
	c.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, can))
	return json.Marshal(c)
}

// Verify checks the signature and returns the document. It does not check the
// window, the subject, or revocation; Check does that against the store.
func Verify(raw []byte, pub ed25519.PublicKey) (*Credential, error) {
	can, err := canonical(raw)
	if err != nil {
		return nil, err
	}
	var c Credential
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(c.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("credential: signature is not present")
	}
	if !ed25519.Verify(pub, can, sig) {
		return nil, errors.New("credential: bad signature")
	}
	return &c, nil
}

func canonical(raw []byte) ([]byte, error) {
	x, err := jcs.Decode(raw)
	if err != nil {
		return nil, err
	}
	m, ok := x.(map[string]any)
	if !ok {
		return nil, errors.New("credential: not a JSON object")
	}
	delete(m, "sig")
	return jcs.Encode(m)
}

func normalizeScopes(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("%w: at least one scope is required", ErrInvalid)
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !validScope(s) {
			return nil, fmt.Errorf("%w: scope %q", ErrInvalid, s)
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	if len(out) > MaxScopes {
		return nil, fmt.Errorf("%w: at most %d scopes", ErrInvalid, MaxScopes)
	}
	sort.Strings(out)
	return out, nil
}

func validScope(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case (r == '.' || r == '_' || r == ':' || r == '-') && i > 0:
		default:
			return false
		}
	}
	return true
}

func validID(id string) bool {
	if id == "" || len(id) > 80 {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-':
		default:
			return false
		}
	}
	return true
}

// Store is the issuer's copy of credentials it signed, plus revocation markers.
// The directory is state/credentials under the data directory. It is not
// state/grants, and this type never writes a grant file.
type Store struct {
	dir      string
	mu       sync.Mutex
	recovery *recoverystate.State
}

// Open creates the credential directory.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir}, nil
}

// Put stores a signed credential. A revoked id cannot be stored again.
func (s *Store) Put(raw []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyRecoveryLocked(); err != nil {
		return err
	}
	c, err := parseSummary(raw)
	if err != nil {
		return err
	}
	revoked, err := s.revocationStateLocked(c.ID)
	if err != nil {
		return err
	}
	if revoked {
		return fmt.Errorf("%w: %s is revoked", ErrInvalid, c.ID)
	}

	path := s.path(c.ID)
	old, oldErr := os.ReadFile(path)
	oldExists := oldErr == nil
	existing := old
	existingErr := oldErr
	if os.IsNotExist(existingErr) {
		// Claim a new id atomically. If another writer got there first,
		// check its version before attempting a replacement.
		if _, err := fsutil.CreateFileExclusive(path, raw, 0o600); !errors.Is(err, os.ErrExist) {
			if err != nil {
				return err
			}
			existing = raw
			existingErr = nil
		} else {
			existing, existingErr = os.ReadFile(path)
		}
	}
	if existingErr != nil {
		return existingErr
	}
	v, err := documentVersion(existing)
	if err != nil {
		return err
	}
	if v != c.V {
		return fmt.Errorf("%w: %s already stores version %d", ErrInvalid, c.ID, v)
	}
	if _, err = fsutil.WriteFileAtomic(path, raw, 0o600); err != nil {
		return err
	}
	if err := s.advanceRecoveryLocked(); err != nil {
		if oldExists {
			_, _ = fsutil.WriteFileAtomic(path, old, 0o600)
		} else {
			_ = os.Remove(path)
		}
		return err
	}
	return nil
}

// Revoke writes the revocation marker. Revoking an id twice is a success.
// The marker is a separate file so the signed document is not rewritten.
func (s *Store) Revoke(id string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyRecoveryLocked(); err != nil {
		return err
	}
	if !validID(id) {
		return fmt.Errorf("%w: id", ErrInvalid)
	}
	revoked, err := s.revocationStateLocked(id)
	if err != nil {
		return err
	}
	if revoked {
		return nil
	}
	body, err := json.Marshal(map[string]any{"id": id, "revoked_at": ids.Format(now)})
	if err != nil {
		return err
	}
	path := s.path(id) + ".revoked"
	if _, err = fsutil.WriteFileAtomic(path, body, 0o600); err != nil {
		return err
	}
	if err := s.advanceRecoveryLocked(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// A symlink is itself a revocation marker, even if its target is missing.
var statRevocation = os.Lstat

// Revoked is for display only. It returns false on lookup errors.
// Use RevocationState when an error must prevent access.
func (s *Store) Revoked(id string) bool {
	ok, err := s.RevocationState(id)
	return err == nil && ok
}

// RevocationState reports whether either version is revoked for id.
// Only a missing marker establishes that the id is unrevoked.
func (s *Store) RevocationState(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyRecoveryLocked(); err != nil {
		return false, err
	}
	if !validID(id) {
		return false, fmt.Errorf("%w: id", ErrInvalid)
	}
	return s.revocationStateLocked(id)
}

func (s *Store) revocationStateLocked(id string) (bool, error) {
	if !validID(id) {
		return false, fmt.Errorf("%w: id", ErrInvalid)
	}
	_, err := statRevocation(s.path(id) + ".revoked")
	if os.IsNotExist(err) {
		return false, nil
	}
	return err == nil, err
}

// Get reads the signed document this issuer stored.
func (s *Store) Get(id string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyRecoveryLocked(); err != nil {
		return nil, false
	}
	return s.getLocked(id)
}

func (s *Store) getLocked(id string) ([]byte, bool) {
	if !validID(id) {
		return nil, false
	}
	b, err := os.ReadFile(s.path(id))
	if err != nil {
		return nil, false
	}
	return b, true
}

// Check loads a version 1 document, verifies it with the issuer's public key,
// and applies window, revocation, subject, and scope. now is the check clock.
// requested must be a non-empty subset of the credential's scope.
func (s *Store) Check(id, issuer, subjectNode, subjectAgent string, requested []string, pub ed25519.PublicKey, now time.Time) Decision {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyRecoveryLocked(); err != nil {
		return Decision{Code: CodeUnavailable, Detail: "the recovery state could not be read"}
	}
	revoked, err := s.revocationStateLocked(id)
	if err != nil {
		return Decision{Code: CodeUnavailable, Detail: "the revocation state could not be read"}
	}
	if revoked {
		return Decision{Code: CodeRevoked, Detail: "the credential was revoked"}
	}
	raw, ok := s.getLocked(id)
	if !ok {
		return Decision{Code: CodeUnknown, Detail: "this issuer has no credential with that id"}
	}
	// Leave malformed JSON to Verify so it retains the legacy decision code.
	var header struct {
		V *int `json:"v"`
	}
	if json.Unmarshal(raw, &header) == nil && header.V != nil && *header.V != 1 {
		return Decision{Code: CodeBadDocument, Detail: "expected a version 1 credential"}
	}
	c, err := Verify(raw, pub)
	if err != nil {
		return Decision{Code: CodeBadSignature, Detail: "the stored credential did not verify"}
	}
	if c.V != 1 || c.ID != id || c.Issuer != issuer {
		return Decision{Code: CodeBadDocument, Detail: "the stored credential does not match the id and issuer that were requested"}
	}
	nb, err1 := ids.Parse(c.NotBefore)
	na, err2 := ids.Parse(c.NotAfter)
	if err1 != nil || err2 != nil {
		return Decision{Code: CodeBadDocument, Detail: "the window could not be read"}
	}
	if now.Before(nb) {
		return Decision{Code: CodeNotYet, Detail: "the credential is not valid yet"}
	}
	if !now.Before(na) {
		return Decision{Code: CodeExpired, Detail: "the credential has expired"}
	}
	if c.SubjectNode != subjectNode || c.SubjectAgent != subjectAgent {
		return Decision{Code: CodeWrongSubject, Detail: "the credential names a different agent"}
	}
	scopes, err := normalizeScopes(requested)
	if err != nil {
		return Decision{Code: CodeScopeDenied, Detail: "the check did not name a scope this credential can allow"}
	}
	have := map[string]bool{}
	for _, sc := range c.Scope {
		have[sc] = true
	}
	for _, sc := range scopes {
		if !have[sc] {
			return Decision{Code: CodeScopeDenied, Detail: "the credential does not include " + sc}
		}
	}
	return Decision{Allow: true, Code: CodeAllow, Detail: "allowed for the named scope; this is not a vault grant"}
}

// List returns version 1 credentials without signatures, including revoked
// ids. Use ListAll for both versions and their revocation states.
func (s *Store) List() ([]Credential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyRecoveryLocked(); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []Credential
	for _, e := range ents {
		name := e.Name()
		id, ok := strings.CutSuffix(name, ".json")
		if e.IsDir() || !ok || id == "" {
			continue
		}
		body, err := os.ReadFile(filepath.Join(s.dir, name))
		if err != nil {
			continue
		}
		v, err := documentVersion(body)
		if err != nil || v != 1 {
			continue
		}
		var c Credential
		if json.Unmarshal(body, &c) != nil {
			continue
		}
		c.Sig = ""
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *Store) path(id string) string { return filepath.Join(s.dir, id+".json") }
