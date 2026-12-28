package delegationprovisioning

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/secretfile"
)

// GenesisDigest is the prev value of the first manifest entry and the digest
// of an empty byte string.
const GenesisDigest = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

const ManifestVersion = 1

var (
	digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	kidRE    = regexp.MustCompile(`^sha256:[0-9a-f]{32}$`)
)

// Kind is a manifest entry kind.
type Kind string

const (
	KindBegin               Kind = "begin"
	KindStoreCreated        Kind = "store_created"
	KindEstablished         Kind = "established"
	KindContainment         Kind = "containment"
	KindContainmentReleased Kind = "containment_released"
	KindRetired             Kind = "retired"
)

// Entry is one signed manifest entry. Only the fields valid for its kind are
// encoded.
type Entry struct {
	V                    int
	Kind                 Kind
	Prev                 string
	EventTime            string
	NodeID               string
	Profile              string
	Roles                []string
	PolicyKeyFingerprint string
	PolicyDigest         string
	StagedRequestDigests []string
	IntendedStores       []string
	Store                string
	GenesisHeadDigest    string
	RuleID               string
	KeyID                string
	Sig                  string
}

// ManifestPath returns the protected manifest path for dataDir.
func ManifestPath(dataDir string) string {
	return filepath.Join(dataDir, "protected", "provisioning.json")
}

// ManifestNextPath returns the publication scratch path for dataDir.
func ManifestNextPath(dataDir string) string {
	return ManifestPath(dataDir) + ".next"
}

// Manifest is an opened, verified provisioning manifest.
type Manifest struct {
	dataDir  string
	nodeID   string
	priv     ed25519.PrivateKey
	pub      ed25519.PublicKey
	entries  []Entry
	warnings []string
}

// NewManifest returns an empty in-memory manifest bound to one node. Calling
// Append with a begin entry publishes it.
func NewManifest(dataDir, nodeID string, priv ed25519.PrivateKey) (*Manifest, error) {
	if dataDir == "" || !identity.ValidNodeID(nodeID) || len(priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalid
	}
	return &Manifest{dataDir: dataDir, nodeID: nodeID, priv: bytes.Clone(priv), pub: priv.Public().(ed25519.PublicKey)}, nil
}

// Entries returns a copy of the manifest entries.
func (m *Manifest) Entries() []Entry {
	if m == nil {
		return nil
	}
	return cloneEntries(m.entries)
}

// Warnings returns warnings collected while opening the manifest, such as a
// removed stray provisioning.json.next.
func (m *Manifest) Warnings() []string {
	if m == nil {
		return nil
	}
	return append([]string(nil), m.warnings...)
}

// Last returns the final entry.
func (m *Manifest) Last() Entry {
	if m == nil || len(m.entries) == 0 {
		return Entry{}
	}
	return cloneEntry(m.entries[len(m.entries)-1])
}

// Begin returns the begin entry.
func (m *Manifest) Begin() Entry {
	if m == nil || len(m.entries) == 0 {
		return Entry{}
	}
	return cloneEntry(m.entries[0])
}

// NodeID returns the node identity the manifest is bound to.
func (m *Manifest) NodeID() string {
	if m == nil {
		return ""
	}
	return m.nodeID
}

func cloneEntry(e Entry) Entry {
	e.Roles = append([]string(nil), e.Roles...)
	e.StagedRequestDigests = append([]string(nil), e.StagedRequestDigests...)
	e.IntendedStores = append([]string(nil), e.IntendedStores...)
	return e
}

func cloneEntries(in []Entry) []Entry {
	out := make([]Entry, len(in))
	for i := range in {
		out[i] = cloneEntry(in[i])
	}
	return out
}

func validToken(s string, max int) bool {
	return s != "" && len(s) <= max && utf8.ValidString(s) &&
		strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

func entryBodyMap(e Entry) (map[string]any, error) {
	body := map[string]any{
		"v":          e.V,
		"kind":       string(e.Kind),
		"prev":       e.Prev,
		"event_time": e.EventTime,
		"node_id":    e.NodeID,
		"key_id":     e.KeyID,
	}
	switch e.Kind {
	case KindBegin:
		roles := e.Roles
		if roles == nil {
			roles = []string{}
		}
		digests := e.StagedRequestDigests
		if digests == nil {
			digests = []string{}
		}
		stores := e.IntendedStores
		if stores == nil {
			stores = []string{}
		}
		body["profile"] = e.Profile
		body["roles"] = roles
		body["policy_key_fingerprint"] = e.PolicyKeyFingerprint
		body["policy_digest"] = e.PolicyDigest
		body["staged_request_digests"] = digests
		body["intended_stores"] = stores
	case KindStoreCreated:
		body["store"] = e.Store
		body["genesis_head_digest"] = e.GenesisHeadDigest
	case KindEstablished, KindContainmentReleased, KindRetired:
	case KindContainment:
		body["rule_id"] = e.RuleID
	default:
		return nil, fmt.Errorf("%w: unknown entry kind %q", ErrInvalid, e.Kind)
	}
	return body, nil
}

func entryBody(e Entry) ([]byte, error) {
	body, err := entryBodyMap(e)
	if err != nil {
		return nil, err
	}
	return jcs.Marshal(body)
}

func entrySignedMap(e Entry) (map[string]any, error) {
	body, err := entryBodyMap(e)
	if err != nil {
		return nil, err
	}
	body["sig"] = e.Sig
	return body, nil
}

func entryCanonical(e Entry) ([]byte, error) {
	m, err := entrySignedMap(e)
	if err != nil {
		return nil, err
	}
	return jcs.Marshal(m)
}

// Digest returns the deterministic entry digest: SHA-256 of the canonical JCS
// body with the signature member omitted.
func (e Entry) Digest() (string, error) {
	if err := validateEntryShape(e); err != nil {
		return "", err
	}
	body, err := entryBody(e)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(body)), nil
}

// VerifySignature verifies the entry signature with the node public key.
func (e Entry) VerifySignature(pub ed25519.PublicKey) error {
	if err := validateEntryShape(e); err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize || e.KeyID != identity.Fingerprint(pub) {
		return fmt.Errorf("%w: entry key identifier does not match node key", ErrInvalid)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(e.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != e.Sig {
		return fmt.Errorf("%w: invalid entry signature encoding", ErrInvalid)
	}
	body, err := entryBody(e)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, body, sig) {
		return fmt.Errorf("%w: entry signature does not verify", ErrInvalid)
	}
	return nil
}

func signEntry(e Entry, nodeID string, priv ed25519.PrivateKey) (Entry, error) {
	if len(priv) != ed25519.PrivateKeySize || !identity.ValidNodeID(nodeID) {
		return Entry{}, ErrInvalid
	}
	e.V = ManifestVersion
	e.NodeID = nodeID
	e.KeyID = identity.Fingerprint(priv.Public().(ed25519.PublicKey))
	e.Sig = ""
	if e.EventTime == "" {
		e.EventTime = ids.Now()
	}
	if err := validateEntryShape(e); err != nil {
		return Entry{}, err
	}
	body, err := entryBody(e)
	if err != nil {
		return Entry{}, err
	}
	e.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	return e, nil
}

func validateEntryShape(e Entry) error {
	if e.V != ManifestVersion || e.NodeID == "" || !identity.ValidNodeID(e.NodeID) ||
		!kidRE.MatchString(e.KeyID) || !digestRE.MatchString(e.Prev) {
		return fmt.Errorf("%w: entry header", ErrInvalid)
	}
	if t, err := ids.Parse(e.EventTime); err != nil || t.IsZero() || ids.Format(t) != e.EventTime {
		return fmt.Errorf("%w: entry event_time", ErrInvalid)
	}
	switch e.Kind {
	case KindBegin:
		if !validToken(e.Profile, 64) || !kidRE.MatchString(e.PolicyKeyFingerprint) {
			return fmt.Errorf("%w: begin profile or policy key fingerprint", ErrInvalid)
		}
		if e.PolicyDigest != "" && !digestRE.MatchString(e.PolicyDigest) {
			return fmt.Errorf("%w: begin policy digest", ErrInvalid)
		}
		if len(e.Roles) == 0 {
			return fmt.Errorf("%w: begin roles", ErrInvalid)
		}
		seenRoles := map[string]bool{}
		for _, r := range e.Roles {
			if seenRoles[r] {
				return fmt.Errorf("%w: duplicate role", ErrInvalid)
			}
			switch Role(r) {
			case RoleSender, RoleIssuer, RoleReceiver:
			default:
				return fmt.Errorf("%w: unknown role", ErrInvalid)
			}
			seenRoles[r] = true
		}
		seenDigest := map[string]bool{}
		for _, d := range e.StagedRequestDigests {
			if !digestRE.MatchString(d) || seenDigest[d] {
				return fmt.Errorf("%w: staged request digest", ErrInvalid)
			}
			seenDigest[d] = true
		}
		if len(e.IntendedStores) == 0 {
			return fmt.Errorf("%w: begin intended stores", ErrInvalid)
		}
		seenStores := map[string]bool{}
		for _, s := range e.IntendedStores {
			if !knownStoreName(StoreName(s)) || seenStores[s] {
				return fmt.Errorf("%w: intended store %q", ErrInvalid, s)
			}
			seenStores[s] = true
		}
	case KindStoreCreated:
		if !knownStoreName(StoreName(e.Store)) || !digestRE.MatchString(e.GenesisHeadDigest) {
			return fmt.Errorf("%w: store_created fields", ErrInvalid)
		}
	case KindContainment:
		if !validToken(e.RuleID, 128) {
			return fmt.Errorf("%w: containment rule id", ErrInvalid)
		}
	case KindEstablished, KindContainmentReleased, KindRetired:
	default:
		return fmt.Errorf("%w: unknown entry kind %q", ErrInvalid, e.Kind)
	}
	return nil
}

// decodeEntryObject parses one JSON object, enforcing the exact member set for
// its kind and rejecting duplicate or noncanonical numeric values through the
// JCS decoder.
func decodeEntryObject(obj map[string]any) (Entry, error) {
	var e Entry
	kindVal, ok := obj["kind"].(string)
	if !ok {
		return e, fmt.Errorf("%w: missing kind", ErrInvalid)
	}
	e.Kind = Kind(kindVal)
	common := []string{"v", "kind", "prev", "event_time", "node_id", "key_id", "sig"}
	var extra []string
	switch e.Kind {
	case KindBegin:
		extra = []string{"profile", "roles", "policy_key_fingerprint", "policy_digest", "staged_request_digests", "intended_stores"}
	case KindStoreCreated:
		extra = []string{"store", "genesis_head_digest"}
	case KindContainment:
		extra = []string{"rule_id"}
	case KindEstablished, KindContainmentReleased, KindRetired:
	default:
		return e, fmt.Errorf("%w: unknown entry kind", ErrInvalid)
	}
	want := append(common, extra...)
	if len(obj) != len(want) {
		return e, fmt.Errorf("%w: entry member set", ErrInvalid)
	}
	for _, k := range want {
		if _, ok := obj[k]; !ok {
			return e, fmt.Errorf("%w: missing entry member %s", ErrInvalid, k)
		}
	}
	num, ok := obj["v"].(json.Number)
	if !ok {
		return e, fmt.Errorf("%w: entry version", ErrInvalid)
	}
	v, err := strconv.Atoi(string(num))
	if err != nil {
		return e, fmt.Errorf("%w: entry version", ErrInvalid)
	}
	e.V = v
	str := func(key string) (string, error) {
		s, ok := obj[key].(string)
		if !ok {
			return "", fmt.Errorf("%w: entry member %s type", ErrInvalid, key)
		}
		return s, nil
	}
	if e.Prev, err = str("prev"); err != nil {
		return e, err
	}
	if e.EventTime, err = str("event_time"); err != nil {
		return e, err
	}
	if e.NodeID, err = str("node_id"); err != nil {
		return e, err
	}
	if e.KeyID, err = str("key_id"); err != nil {
		return e, err
	}
	if e.Sig, err = str("sig"); err != nil {
		return e, err
	}
	switch e.Kind {
	case KindBegin:
		if e.Profile, err = str("profile"); err != nil {
			return e, err
		}
		if e.PolicyKeyFingerprint, err = str("policy_key_fingerprint"); err != nil {
			return e, err
		}
		if e.PolicyDigest, err = str("policy_digest"); err != nil {
			return e, err
		}
		strs := func(key string) ([]string, error) {
			arr, ok := obj[key].([]any)
			if !ok {
				return nil, fmt.Errorf("%w: entry member %s type", ErrInvalid, key)
			}
			out := make([]string, 0, len(arr))
			for _, v := range arr {
				s, ok := v.(string)
				if !ok {
					return nil, fmt.Errorf("%w: entry member %s element", ErrInvalid, key)
				}
				out = append(out, s)
			}
			return out, nil
		}
		if e.Roles, err = strs("roles"); err != nil {
			return e, err
		}
		if e.StagedRequestDigests, err = strs("staged_request_digests"); err != nil {
			return e, err
		}
		if e.IntendedStores, err = strs("intended_stores"); err != nil {
			return e, err
		}
	case KindStoreCreated:
		if e.Store, err = str("store"); err != nil {
			return e, err
		}
		if e.GenesisHeadDigest, err = str("genesis_head_digest"); err != nil {
			return e, err
		}
	case KindContainment:
		if e.RuleID, err = str("rule_id"); err != nil {
			return e, err
		}
	}
	if err := validateEntryShape(e); err != nil {
		return e, err
	}
	return e, nil
}

func parseManifest(raw []byte, nodeID string, priv ed25519.PrivateKey) ([]Entry, error) {
	if len(priv) != ed25519.PrivateKeySize || len(raw) == 0 || len(raw) > 16<<20 {
		return nil, fmt.Errorf("%w: manifest size or key", ErrStorageIntegrityFailure)
	}
	pub := priv.Public().(ed25519.PublicKey)
	v, err := jcs.Decode(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: manifest JSON: %v", ErrStorageIntegrityFailure, err)
	}
	arr, ok := v.([]any)
	if !ok || len(arr) == 0 {
		return nil, fmt.Errorf("%w: manifest is not a nonempty list", ErrStorageIntegrityFailure)
	}
	entries := make([]Entry, 0, len(arr))
	for i, item := range arr {
		obj, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: manifest entry %d is not an object", ErrStorageIntegrityFailure, i+1)
		}
		e, err := decodeEntryObject(obj)
		if err != nil {
			return nil, fmt.Errorf("%w: manifest entry %d: %v", ErrStorageIntegrityFailure, i+1, err)
		}
		entries = append(entries, e)
	}
	if err := validateEntries(entries, nodeID, pub); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStorageIntegrityFailure, err)
	}
	return entries, nil
}

func validateEntries(entries []Entry, nodeID string, pub ed25519.PublicKey) error {
	if len(entries) == 0 {
		return fmt.Errorf("%w: empty manifest", ErrInvalid)
	}
	var begin *Entry
	recorded := map[string]bool{}
	prevKind := Kind("")
	for i := range entries {
		e := entries[i]
		if err := validateEntryShape(e); err != nil {
			return err
		}
		if e.NodeID != nodeID {
			return fmt.Errorf("%w: entry node does not match this node", ErrInvalid)
		}
		wantPrev := GenesisDigest
		if i > 0 {
			d, err := entries[i-1].Digest()
			if err != nil {
				return err
			}
			wantPrev = d
		}
		if e.Prev != wantPrev {
			return fmt.Errorf("%w: entry %d prev digest does not chain", ErrInvalid, i+1)
		}
		if err := e.VerifySignature(pub); err != nil {
			return err
		}
		switch e.Kind {
		case KindBegin:
			if prevKind != "" {
				return fmt.Errorf("%w: begin is not the first entry", ErrInvalid)
			}
			cp := cloneEntry(e)
			begin = &cp
		case KindStoreCreated:
			if prevKind != KindBegin && prevKind != KindStoreCreated {
				return fmt.Errorf("%w: store_created after %s", ErrInvalid, prevKind)
			}
			if begin == nil || !containsString(begin.IntendedStores, e.Store) {
				return fmt.Errorf("%w: store_created names an unintended store", ErrInvalid)
			}
			if recorded[e.Store] {
				return fmt.Errorf("%w: duplicate store_created", ErrInvalid)
			}
			recorded[e.Store] = true
		case KindEstablished:
			if prevKind != KindBegin && prevKind != KindStoreCreated {
				return fmt.Errorf("%w: established after %s", ErrInvalid, prevKind)
			}
			if begin == nil {
				return fmt.Errorf("%w: established without begin", ErrInvalid)
			}
			for _, s := range begin.IntendedStores {
				if !recorded[s] {
					return fmt.Errorf("%w: established before store %s was recorded", ErrInvalid, s)
				}
			}
		case KindContainment:
			if prevKind != KindEstablished {
				return fmt.Errorf("%w: containment after %s", ErrInvalid, prevKind)
			}
		case KindContainmentReleased:
			if prevKind != KindContainment {
				return fmt.Errorf("%w: containment_released after %s", ErrInvalid, prevKind)
			}
		case KindRetired:
			if prevKind != KindEstablished && prevKind != KindContainmentReleased {
				return fmt.Errorf("%w: retired after %s", ErrInvalid, prevKind)
			}
		}
		prevKind = e.Kind
	}
	if begin == nil {
		return fmt.Errorf("%w: manifest lacks begin", ErrInvalid)
	}
	return nil
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func encodeEntries(entries []Entry) ([]byte, error) {
	arr := make([]any, 0, len(entries))
	for _, e := range entries {
		m, err := entrySignedMap(e)
		if err != nil {
			return nil, err
		}
		arr = append(arr, m)
	}
	return jcs.Marshal(arr)
}

func prefixEntriesEqual(a, b []Entry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Sig != b[i].Sig || a[i].Kind != b[i].Kind || a[i].Prev != b[i].Prev {
			return false
		}
	}
	return true
}

func ensureProtectedDir(dataDir string) error {
	dir := filepath.Dir(ManifestPath(dataDir))
	if _, err := os.Lstat(dir); err == nil {
		fi, err := os.Stat(dir)
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return fmt.Errorf("%w: protected path is not a directory", ErrStorageIntegrityFailure)
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if _, err := fsutil.SyncDir(filepath.Dir(dir)); err != nil {
		return err
	}
	return nil
}

func publishManifest(dataDir string, entries []Entry) error {
	raw, err := encodeEntries(entries)
	if err != nil {
		return err
	}
	if err := ensureProtectedDir(dataDir); err != nil {
		return err
	}
	next := ManifestNextPath(dataDir)
	if info, err := os.Lstat(next); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: provisioning.json.next is not a regular file", ErrStorageIntegrityFailure)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if _, err := secretfile.Write(next, raw, 0o600, secretfile.Key); err != nil {
		return err
	}
	if err := os.Rename(next, ManifestPath(dataDir)); err != nil {
		return err
	}
	_, err = fsutil.SyncDir(filepath.Dir(ManifestPath(dataDir)))
	return err
}

// prepareEntry fills the signed header and chaining fields for a new entry.
// When the caller has not captured an event time, it captures the current
// time so every manifest entry carries the truthful lifecycle transition time.
func (m *Manifest) prepareEntry(e Entry) (Entry, error) {
	if m == nil || !identity.ValidNodeID(m.nodeID) || len(m.priv) != ed25519.PrivateKeySize {
		return Entry{}, ErrInvalid
	}
	e.V = ManifestVersion
	e.NodeID = m.nodeID
	e.KeyID = identity.Fingerprint(m.pub)
	e.Sig = ""
	if len(m.entries) == 0 {
		e.Prev = GenesisDigest
	} else {
		prev, err := m.entries[len(m.entries)-1].Digest()
		if err != nil {
			return Entry{}, err
		}
		e.Prev = prev
	}
	if e.EventTime == "" {
		e.EventTime = ids.Now()
	}
	if err := validateEntryShape(e); err != nil {
		return Entry{}, err
	}
	return e, nil
}

// Append validates, signs and durably publishes one new entry. It returns the
// signed entry.
func (m *Manifest) Append(e Entry) (Entry, error) {
	e, err := m.prepareEntry(e)
	if err != nil {
		return Entry{}, err
	}
	body, err := entryBody(e)
	if err != nil {
		return Entry{}, err
	}
	e.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(m.priv, body))
	nextEntries := append(cloneEntries(m.entries), cloneEntry(e))
	if err := validateEntries(nextEntries, m.nodeID, m.pub); err != nil {
		return Entry{}, err
	}
	if err := publishManifest(m.dataDir, nextEntries); err != nil {
		return Entry{}, err
	}
	m.entries = nextEntries
	return cloneEntry(e), nil
}

// Open loads and verifies the manifest, applying the recovery rules of section
// 4.2. It returns (nil, nil) when there is no manifest and no .next.
func Open(dataDir, nodeID string, priv ed25519.PrivateKey) (*Manifest, error) {
	if dataDir == "" || !identity.ValidNodeID(nodeID) || len(priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalid
	}
	curPath, nextPath := ManifestPath(dataDir), ManifestNextPath(dataDir)
	_, curStatErr := os.Lstat(curPath)
	curExists := curStatErr == nil
	if curStatErr != nil && !os.IsNotExist(curStatErr) {
		return nil, fmt.Errorf("%w: current manifest: %v", ErrStorageIntegrityFailure, curStatErr)
	}
	_, nextStatErr := os.Lstat(nextPath)
	nextExists := nextStatErr == nil
	if nextStatErr != nil && !os.IsNotExist(nextStatErr) {
		return nil, fmt.Errorf("%w: provisioning.json.next: %v", ErrStorageIntegrityFailure, nextStatErr)
	}
	base := &Manifest{dataDir: dataDir, nodeID: nodeID, priv: bytes.Clone(priv), pub: priv.Public().(ed25519.PublicKey)}
	if curExists {
		curRaw, err := readManifestFile(curPath)
		if err != nil {
			return nil, fmt.Errorf("%w: current manifest: %v", ErrStorageIntegrityFailure, err)
		}
		cur, err := parseManifest(curRaw, nodeID, priv)
		if err != nil {
			return nil, fmt.Errorf("%w: current manifest unverifiable: %v", ErrStorageIntegrityFailure, err)
		}
		base.entries = cur
		if nextExists {
			recovered := false
			if nextRaw, rerr := readManifestFile(nextPath); rerr == nil {
				if next, nerr := parseManifest(nextRaw, nodeID, priv); nerr == nil &&
					len(next) == len(cur)+1 && prefixEntriesEqual(next[:len(cur)], cur) {
					if err := os.Rename(nextPath, curPath); err != nil {
						return nil, fmt.Errorf("%w: publish recovered manifest: %w", ErrStorageIntegrityFailure, err)
					}
					if _, err := fsutil.SyncDir(filepath.Dir(curPath)); err != nil {
						return nil, fmt.Errorf("%w: sync recovered manifest directory: %w", ErrStorageIntegrityFailure, err)
					}
					base.entries = next
					recovered = true
				}
			}
			if !recovered {
				nextInfo, lerr := os.Lstat(nextPath)
				if lerr == nil && !nextInfo.Mode().IsRegular() {
					return nil, fmt.Errorf("%w: provisioning.json.next is not a regular file", ErrStorageIntegrityFailure)
				}
				if lerr != nil && !os.IsNotExist(lerr) {
					return nil, fmt.Errorf("%w: inspect provisioning.json.next: %w", ErrStorageIntegrityFailure, lerr)
				}
				if lerr == nil {
					if err := os.Remove(nextPath); err != nil {
						return nil, fmt.Errorf("%w: remove stray provisioning.json.next: %w", ErrStorageIntegrityFailure, err)
					}
					if _, err := fsutil.SyncDir(filepath.Dir(nextPath)); err != nil {
						return nil, fmt.Errorf("%w: sync protected directory after removing provisioning.json.next: %w", ErrStorageIntegrityFailure, err)
					}
					base.warnings = append(base.warnings, "removed stray provisioning.json.next")
				}
			}
		}
		return base, nil
	}
	if !nextExists {
		return nil, nil
	}
	nextRaw, err := readManifestFile(nextPath)
	if err != nil {
		return nil, fmt.Errorf("%w: unusable lone provisioning.json.next", ErrStorageIntegrityFailure)
	}
	next, nerr := parseManifest(nextRaw, nodeID, priv)
	if nerr != nil || len(next) != 1 || next[0].Kind != KindBegin || hasOtherProtectedArtifact(dataDir) {
		return nil, fmt.Errorf("%w: unusable lone provisioning.json.next", ErrStorageIntegrityFailure)
	}
	if err := os.Rename(nextPath, curPath); err != nil {
		return nil, fmt.Errorf("%w: publish lone provisioning.json.next: %w", ErrStorageIntegrityFailure, err)
	}
	if _, err := fsutil.SyncDir(filepath.Dir(curPath)); err != nil {
		return nil, fmt.Errorf("%w: sync lone manifest directory: %w", ErrStorageIntegrityFailure, err)
	}
	base.entries = next
	return base, nil
}

func manifestNodeID(raw []byte) (string, error) {
	v, err := jcs.Decode(raw)
	if err != nil {
		return "", fmt.Errorf("%w: manifest JSON: %v", ErrStorageIntegrityFailure, err)
	}
	arr, ok := v.([]any)
	if !ok || len(arr) == 0 {
		return "", fmt.Errorf("%w: manifest is not a nonempty list", ErrStorageIntegrityFailure)
	}
	obj, ok := arr[0].(map[string]any)
	if !ok {
		return "", fmt.Errorf("%w: manifest begin is not an object", ErrStorageIntegrityFailure)
	}
	nodeID, ok := obj["node_id"].(string)
	if !ok || !identity.ValidNodeID(nodeID) {
		return "", fmt.Errorf("%w: manifest begin node id", ErrStorageIntegrityFailure)
	}
	return nodeID, nil
}

func readOnlyManifestEntries(path string, priv ed25519.PrivateKey) ([]Entry, error) {
	raw, err := readManifestFile(path)
	if err != nil {
		return nil, err
	}
	nodeID, err := manifestNodeID(raw)
	if err != nil {
		return nil, err
	}
	return parseManifest(raw, nodeID, priv)
}

func adminAuditRecordedOrEstablished(entries []Entry) bool {
	if len(entries) == 0 {
		return false
	}
	for _, e := range entries {
		if e.Kind == KindStoreCreated && e.Store == string(StoreAdminAudit) {
			return true
		}
	}
	switch (&Manifest{entries: entries}).Mode() {
	case ModeNormal, ModeContained, ModeReleased, ModeRetired:
		return true
	}
	return false
}

// InspectAdminAuditEstablished reports, without modifying protected storage,
// whether a current or pending (.next) signed manifest records creation of the
// admin audit store or has reached a lifecycle mode past provisioning. It is
// used by read-only preflight when both admin audit artifacts are absent so
// total loss of an established audit store refuses before manifest promotion
// or discard. A malformed or unverifiable .next is ignored here; the normal
// manifest opener applies its own section 4.2 rules.
func InspectAdminAuditEstablished(dataDir string, priv ed25519.PrivateKey) (bool, error) {
	if dataDir == "" || len(priv) != ed25519.PrivateKeySize {
		return false, ErrInvalid
	}
	curPath, nextPath := ManifestPath(dataDir), ManifestNextPath(dataDir)
	_, curErr := os.Lstat(curPath)
	curExists := curErr == nil
	if curErr != nil && !os.IsNotExist(curErr) {
		return false, fmt.Errorf("%w: current manifest: %v", ErrStorageIntegrityFailure, curErr)
	}
	_, nextErr := os.Lstat(nextPath)
	nextExists := nextErr == nil
	if nextErr != nil && !os.IsNotExist(nextErr) {
		return false, fmt.Errorf("%w: provisioning.json.next: %v", ErrStorageIntegrityFailure, nextErr)
	}
	if curExists {
		entries, err := readOnlyManifestEntries(curPath, priv)
		if err != nil {
			return false, fmt.Errorf("%w: current manifest unverifiable: %v", ErrStorageIntegrityFailure, err)
		}
		if adminAuditRecordedOrEstablished(entries) {
			return true, nil
		}
	}
	if nextExists {
		if entries, err := readOnlyManifestEntries(nextPath, priv); err == nil && adminAuditRecordedOrEstablished(entries) {
			return true, nil
		}
	}
	return false, nil
}

func readManifestFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: not a regular file: %s", ErrStorageIntegrityFailure, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return raw, nil
}
