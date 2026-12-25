package credential

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Summary describes a stored credential without its signature. The audience,
// destination, operation and request ID are populated only for version 2.
type Summary struct {
	V                int      `json:"v"`
	ID               string   `json:"id"`
	Issuer           string   `json:"issuer"`
	SubjectNode      string   `json:"subject_node"`
	SubjectAgent     string   `json:"subject_agent"`
	Scope            []string `json:"scope"`
	NotBefore        string   `json:"not_before"`
	NotAfter         string   `json:"not_after"`
	Revoked          bool     `json:"revoked"`
	AudienceNode     string   `json:"audience_node,omitempty"`
	DestinationNode  string   `json:"destination_node,omitempty"`
	DestinationAgent string   `json:"destination_agent,omitempty"`
	Operation        string   `json:"operation,omitempty"`
	RequestID        string   `json:"request_id,omitempty"`
}

var errUnknownVersion = fmt.Errorf("%w: expected version 1 or 2", ErrInvalid)

// documentVersion scans only top-level members. A map would lose duplicate
// keys, and canonicalizing numbers would turn 2.0 and 2e0 into 2.
func documentVersion(raw []byte) (int, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return 0, fmt.Errorf("%w: expected a credential object", ErrInvalid)
	}
	var version *int64
	var value json.RawMessage
	for dec.More() {
		key, err := dec.Token()
		if err != nil || dec.Decode(&value) != nil {
			return 0, fmt.Errorf("%w: malformed credential member", ErrInvalid)
		}
		// encoding/json also matches "V" to the v1 struct's "v" tag.
		if key == "V" || (key == "v" && version != nil) {
			return 0, fmt.Errorf("%w: ambiguous credential version", ErrInvalid)
		}
		if key == "v" && (json.Unmarshal(value, &version) != nil || version == nil) {
			return 0, fmt.Errorf("%w: expected version 1 or 2", ErrInvalid)
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || version == nil {
		return 0, fmt.Errorf("%w: incomplete credential or missing version", ErrInvalid)
	}
	if _, err := dec.Token(); err != io.EOF {
		return 0, fmt.Errorf("%w: trailing credential data", ErrInvalid)
	}
	// Only a complete document with one integer tag can be an unknown version.
	if *version != 1 && *version != 2 {
		return 0, errUnknownVersion
	}
	return int(*version), nil
}

// parseSummary applies the same document checks on insertion and inspection.
// Revocation is separate from the signed document.
func parseSummary(raw []byte) (Summary, error) {
	v, err := documentVersion(raw)
	if err != nil {
		return Summary{}, err
	}
	if v == 1 {
		var c Credential
		if err := json.Unmarshal(raw, &c); err != nil || !validID(c.ID) {
			return Summary{}, fmt.Errorf("%w: stored document has no usable id", ErrInvalid)
		}
		return Summary{
			V: c.V, ID: c.ID, Issuer: c.Issuer, SubjectNode: c.SubjectNode, SubjectAgent: c.SubjectAgent,
			Scope: c.Scope, NotBefore: c.NotBefore, NotAfter: c.NotAfter,
		}, nil
	}
	c, err := ParseV2(raw)
	if err != nil {
		return Summary{}, err
	}
	return Summary{
		V: c.V, ID: c.ID, Issuer: c.Issuer, SubjectNode: c.SubjectNode, SubjectAgent: c.SubjectAgent,
		Scope: c.Scope, NotBefore: c.NotBefore, NotAfter: c.NotAfter,
		AudienceNode: c.AudienceNode, DestinationNode: c.DestinationNode, DestinationAgent: c.DestinationAgent,
		Operation: c.Operation, RequestID: c.RequestID,
	}, nil
}

// ListAll returns both versions in ID order. Any document or revocation
// lookup error fails the entire listing.
func (s *Store) ListAll() ([]Summary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyRecoveryLocked(); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []Summary
	for _, e := range ents {
		name := e.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(s.dir, name))
		if err != nil {
			return nil, err
		}
		c, err := parseSummary(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if name != c.ID+".json" {
			return nil, fmt.Errorf("%w: credential id does not match %s", ErrInvalid, name)
		}
		c.Revoked, err = s.revocationStateLocked(c.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
