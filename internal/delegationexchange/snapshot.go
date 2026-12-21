package delegationexchange

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// Snapshot document types and lifetime (section 4.6).
const (
	SnapshotQueryType = "delegation.snapshot.query"
	SnapshotType      = "delegation.snapshot"
)

// MaxSnapshotLifetime is the longest bounded snapshot validity interval
// (section 4.6: at most 30 seconds).
const MaxSnapshotLifetime = 30 * time.Second

var (
	snapshotQMembers = []string{"v", "type", "domain", "receiver_node",
		"status_node", "issuer", "rule_id", "roster_seq", "roster_digest",
		"policy_seq", "policy_digest", "challenge", "created_at"}
	snapshotRMembers = []string{"v", "type", "domain", "status_node", "status_kid",
		"receiver_node", "issuer", "rule_id", "request_digest", "challenge",
		"roster_seq", "roster_digest", "policy_seq", "policy_digest",
		"revocation_sequence", "complete", "rule_enabled", "active_credentials",
		"revoked_ids", "revoked_kids", "disabled_agents", "issued_at", "not_after",
		"sig"}
	activeCredMembers = []string{"id", "credential_digest", "request_id",
		"action_digest", "not_after"}
)

// SnapshotQuery is the receiver's request for a complete bounded snapshot.
// It carries no signature of its own: the authenticated transport request
// covers it.
type SnapshotQuery struct {
	V            int    `json:"v"`
	Type         string `json:"type"`
	Domain       string `json:"domain"`
	ReceiverNode string `json:"receiver_node"`
	StatusNode   string `json:"status_node"`
	Issuer       string `json:"issuer"`
	RuleID       string `json:"rule_id"`
	RosterSeq    int64  `json:"roster_seq"`
	RosterDigest string `json:"roster_digest"`
	PolicySeq    int64  `json:"policy_seq"`
	PolicyDigest string `json:"policy_digest"`
	Challenge    string `json:"challenge"`
	CreatedAt    string `json:"created_at"`
}

// ActiveCredential is one complete active credential entry of the snapshot.
type ActiveCredential struct {
	ID               string `json:"id"`
	CredentialDigest string `json:"credential_digest"`
	RequestID        string `json:"request_id"`
	ActionDigest     string `json:"action_digest"`
	NotAfter         string `json:"not_after"`
}

// SnapshotResponse is the status authority's signed bounded snapshot for one
// issuer, receiver and rule. All arrays are mandatory, including empty ones.
type SnapshotResponse struct {
	V                  int                `json:"v"`
	Type               string             `json:"type"`
	Domain             string             `json:"domain"`
	StatusNode         string             `json:"status_node"`
	StatusKID          string             `json:"status_kid"`
	ReceiverNode       string             `json:"receiver_node"`
	Issuer             string             `json:"issuer"`
	RuleID             string             `json:"rule_id"`
	RequestDigest      string             `json:"request_digest"`
	Challenge          string             `json:"challenge"`
	RosterSeq          int64              `json:"roster_seq"`
	RosterDigest       string             `json:"roster_digest"`
	PolicySeq          int64              `json:"policy_seq"`
	PolicyDigest       string             `json:"policy_digest"`
	RevocationSequence int64              `json:"revocation_sequence"`
	Complete           bool               `json:"complete"`
	RuleEnabled        bool               `json:"rule_enabled"`
	ActiveCredentials  []ActiveCredential `json:"active_credentials"`
	RevokedIDs         []string           `json:"revoked_ids"`
	RevokedKIDs        []string           `json:"revoked_kids"`
	DisabledAgents     []string           `json:"disabled_agents"`
	IssuedAt           string             `json:"issued_at"`
	NotAfter           string             `json:"not_after"`
	Sig                string             `json:"sig,omitempty"`
}

// ParseSnapshotQuery checks the query strictly.
func ParseSnapshotQuery(raw []byte) (*SnapshotQuery, error) {
	if err := checkSize(raw, MaxQueryBytes); err != nil {
		return nil, err
	}
	if _, err := strictObject(raw, snapshotQMembers); err != nil {
		return nil, err
	}
	var q SnapshotQuery
	if err := jcs.Unmarshal(raw, &q); err != nil {
		return nil, invalidf("%v", err)
	}
	if err := q.validate(); err != nil {
		return nil, err
	}
	return &q, nil
}

// Digest is the request_digest a snapshot must carry: H(JCS(query)).
func (q *SnapshotQuery) Digest() (string, error) {
	if q == nil {
		return "", invalidf("nil snapshot query")
	}
	if err := q.validate(); err != nil {
		return "", err
	}
	body, err := jcs.Marshal(q)
	if err != nil {
		return "", invalidf("%v", err)
	}
	return digestHex(body), nil
}

func (q *SnapshotQuery) validate() error {
	if q.V != Version || q.Type != SnapshotQueryType {
		return invalidf("expected delegation.snapshot.query version 1")
	}
	if !validIdentityText(q.Domain) {
		return invalidf("domain must be nonempty UTF-8 within %d bytes without whitespace or control characters", MaxIdentityBytes)
	}
	for _, node := range []string{q.ReceiverNode, q.StatusNode, q.Issuer} {
		if !identity.ValidNodeID(node) {
			return invalidf("invalid node ID")
		}
	}
	if !validIdentityText(q.RuleID) {
		return invalidf("rule_id must be nonempty UTF-8 within %d bytes without whitespace or control characters", MaxIdentityBytes)
	}
	if q.RosterSeq <= 0 || q.PolicySeq <= 0 {
		return invalidf("roster_seq and policy_seq must be positive")
	}
	if !digestRe.MatchString(q.RosterDigest) || !digestRe.MatchString(q.PolicyDigest) {
		return invalidf("roster_digest and policy_digest must be sha256 digests")
	}
	if !challRe.MatchString(q.Challenge) {
		return invalidf("challenge must be 32 bytes in lowercase hex")
	}
	if _, err := docTime("created_at", q.CreatedAt); err != nil {
		return err
	}
	return nil
}

// SignSnapshotResponse validates a complete snapshot, replaces Sig, and
// returns the serialized document. The status signing key must match
// s.StatusKID.
func SignSnapshotResponse(s *SnapshotResponse, priv ed25519.PrivateKey) ([]byte, error) {
	if s == nil || len(priv) != ed25519.PrivateKeySize {
		return nil, invalidf("expected a snapshot and an Ed25519 private key")
	}
	// All arrays are mandatory in the document; a nil slice is normalized to
	// an empty array so a signed snapshot always parses.
	if s.ActiveCredentials == nil {
		s.ActiveCredentials = []ActiveCredential{}
	}
	if s.RevokedIDs == nil {
		s.RevokedIDs = []string{}
	}
	if s.RevokedKIDs == nil {
		s.RevokedKIDs = []string{}
	}
	if s.DisabledAgents == nil {
		s.DisabledAgents = []string{}
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	if s.StatusKID != identity.Fingerprint(priv.Public().(ed25519.PublicKey)) {
		return nil, invalidf("status_kid must match the status signing key")
	}
	unsigned := *s
	unsigned.Sig = ""
	body, err := jcs.Marshal(unsigned)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	s.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	out, err := jcs.Marshal(s)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	return out, nil
}

// ParseSnapshotResponse checks the snapshot strictly and requires a well-formed
// signature field, without authenticating the signature.
func ParseSnapshotResponse(raw []byte) (*SnapshotResponse, error) {
	var s SnapshotResponse
	if _, _, err := s.decode(raw); err != nil {
		return nil, err
	}
	return &s, nil
}

// VerifySnapshotResponse parses the snapshot and authenticates its signature
// with the pinned status signing key from the applicable policy rule.
func VerifySnapshotResponse(raw []byte, statusKey ed25519.PublicKey) (*SnapshotResponse, error) {
	var s SnapshotResponse
	doc, sig, err := s.decode(raw)
	if err != nil {
		return nil, err
	}
	if len(statusKey) != ed25519.PublicKeySize || s.StatusKID != identity.Fingerprint(statusKey) {
		return nil, invalidf("status_kid must match the pinned status signing key")
	}
	delete(doc, "sig")
	body, err := jcs.Encode(doc)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	if !ed25519.Verify(statusKey, body, sig) {
		return nil, invalidf("bad signature")
	}
	return &s, nil
}

// CheckBindings checks that the snapshot answers this query: the request
// digest and every query-derived member are equal.
func (s *SnapshotResponse) CheckBindings(q *SnapshotQuery) error {
	if s == nil || q == nil {
		return invalidf("both a snapshot and a snapshot query are required")
	}
	digest, err := q.Digest()
	if err != nil {
		return err
	}
	if s.RequestDigest != digest {
		return invalidf("request_digest does not match the snapshot query")
	}
	for _, b := range []struct{ name, got, want string }{
		{"domain", s.Domain, q.Domain},
		{"status_node", s.StatusNode, q.StatusNode},
		{"receiver_node", s.ReceiverNode, q.ReceiverNode},
		{"issuer", s.Issuer, q.Issuer},
		{"rule_id", s.RuleID, q.RuleID},
		{"challenge", s.Challenge, q.Challenge},
		{"roster_digest", s.RosterDigest, q.RosterDigest},
		{"policy_digest", s.PolicyDigest, q.PolicyDigest},
	} {
		if b.got != b.want {
			return invalidf("%s does not match the snapshot query", b.name)
		}
	}
	if s.RosterSeq != q.RosterSeq || s.PolicySeq != q.PolicySeq {
		return invalidf("authorization heads do not match the snapshot query")
	}
	return nil
}

func (s *SnapshotResponse) decode(raw []byte) (map[string]any, []byte, error) {
	if err := checkSize(raw, MaxSnapshotBytes); err != nil {
		return nil, nil, err
	}
	doc, err := strictObject(raw, snapshotRMembers)
	if err != nil {
		return nil, nil, err
	}
	if err := checkSnapshotArrays(doc); err != nil {
		return nil, nil, err
	}
	if err := jcs.Unmarshal(raw, s); err != nil {
		return nil, nil, invalidf("%v", err)
	}
	if err := s.validate(); err != nil {
		return nil, nil, err
	}
	if len(s.Sig) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return nil, nil, invalidf("missing or invalid signature length")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, invalidf("invalid signature encoding")
	}
	return doc, sig, nil
}

// checkSnapshotArrays requires the three arrays to be JSON arrays of
// non-null elements and each active credential entry to contain exactly its
// five members.
func checkSnapshotArrays(doc map[string]any) error {
	active, ok := doc["active_credentials"].([]any)
	if !ok {
		return invalidf("active_credentials must be an array")
	}
	for i, e := range active {
		m, ok := e.(map[string]any)
		if !ok {
			return invalidf("active_credentials[%d] must be an object", i)
		}
		if err := requireMembers(m, fmt.Sprintf("active_credentials[%d]", i), activeCredMembers); err != nil {
			return err
		}
	}
	for _, name := range []string{"revoked_ids", "revoked_kids", "disabled_agents"} {
		arr, ok := doc[name].([]any)
		if !ok {
			return invalidf("%s must be an array", name)
		}
		for i, e := range arr {
			if e == nil {
				return invalidf("%s[%d] must not be null", name, i)
			}
		}
	}
	return nil
}

func requireMembers(obj map[string]any, where string, names []string) error {
	for _, name := range names {
		v, ok := obj[name]
		if !ok || v == nil {
			return invalidf("%s: missing or null member %q", where, name)
		}
	}
	return nil
}

func (s *SnapshotResponse) validate() error {
	if s.V != Version || s.Type != SnapshotType {
		return invalidf("expected delegation.snapshot version 1")
	}
	if !validIdentityText(s.Domain) {
		return invalidf("domain must be nonempty UTF-8 within %d bytes without whitespace or control characters", MaxIdentityBytes)
	}
	for _, node := range []string{s.StatusNode, s.ReceiverNode, s.Issuer} {
		if !identity.ValidNodeID(node) {
			return invalidf("invalid node ID")
		}
	}
	if !keyIDRe.MatchString(s.StatusKID) {
		return invalidf("invalid status_kid")
	}
	if !validIdentityText(s.RuleID) {
		return invalidf("rule_id must be nonempty UTF-8 within %d bytes without whitespace or control characters", MaxIdentityBytes)
	}
	if !digestRe.MatchString(s.RequestDigest) {
		return invalidf("request_digest must be a sha256 digest")
	}
	if !challRe.MatchString(s.Challenge) {
		return invalidf("challenge must be 32 bytes in lowercase hex")
	}
	if s.RosterSeq <= 0 || s.PolicySeq <= 0 {
		return invalidf("roster_seq and policy_seq must be positive")
	}
	if !digestRe.MatchString(s.RosterDigest) || !digestRe.MatchString(s.PolicyDigest) {
		return invalidf("roster_digest and policy_digest must be sha256 digests")
	}
	if s.RevocationSequence < 0 {
		return invalidf("revocation_sequence must not be negative")
	}
	if !s.Complete {
		return invalidf("complete must be true")
	}
	seenID := map[string]bool{}
	seenDigest := map[string]bool{}
	for i, c := range s.ActiveCredentials {
		if ids.ValidateUUIDv7(c.ID) != nil || c.ID != strings.ToLower(c.ID) {
			return invalidf("active_credentials[%d]: id must be a lowercase UUIDv7", i)
		}
		if ids.ValidateUUIDv7(c.RequestID) != nil || c.RequestID != strings.ToLower(c.RequestID) {
			return invalidf("active_credentials[%d]: request_id must be a lowercase UUIDv7", i)
		}
		if !digestRe.MatchString(c.CredentialDigest) || !digestRe.MatchString(c.ActionDigest) {
			return invalidf("active_credentials[%d]: digests must be sha256 digests", i)
		}
		if _, err := docTime("not_after", c.NotAfter); err != nil {
			return err
		}
		if seenID[c.ID] {
			return invalidf("duplicate active credential id")
		}
		seenID[c.ID] = true
		if seenDigest[c.CredentialDigest] {
			return invalidf("duplicate active credential digest")
		}
		seenDigest[c.CredentialDigest] = true
	}
	revoked := map[string]bool{}
	for _, id := range s.RevokedIDs {
		if ids.ValidateUUIDv7(id) != nil || id != strings.ToLower(id) {
			return invalidf("revoked_ids must be lowercase UUIDv7 values")
		}
		if revoked[id] {
			return invalidf("revoked_ids must not repeat an id")
		}
		revoked[id] = true
		if seenID[id] {
			return invalidf("a credential cannot be both active and revoked")
		}
	}
	seenKID := map[string]bool{}
	for _, kid := range s.RevokedKIDs {
		if !keyIDRe.MatchString(kid) {
			return invalidf("revoked_kids must be key identifiers")
		}
		if seenKID[kid] {
			return invalidf("revoked_kids must not repeat a key identifier")
		}
		seenKID[kid] = true
	}
	seenAgent := map[string]bool{}
	for _, agent := range s.DisabledAgents {
		if !identity.ValidAgentName(agent) {
			return invalidf("disabled_agents must be agent names")
		}
		if seenAgent[agent] {
			return invalidf("disabled_agents must not repeat an agent")
		}
		seenAgent[agent] = true
	}
	issued, err := docTime("issued_at", s.IssuedAt)
	if err != nil {
		return err
	}
	notAfter, err := docTime("not_after", s.NotAfter)
	if err != nil {
		return err
	}
	if !issued.Before(notAfter) {
		return invalidf("not_after must be after issued_at")
	}
	if notAfter.Sub(issued) > MaxSnapshotLifetime {
		return invalidf("validity interval must not exceed 30 seconds")
	}
	return nil
}
